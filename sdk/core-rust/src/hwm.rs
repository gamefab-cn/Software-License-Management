use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

use crate::error::{codes, LicenseError, LicenseResult};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HwmRecord {
    last_seen_ts: i64,
    max_revocation_seq: i64,
    highest_revision: i32,
    hmac: String,
}

pub struct HighWaterMarkStore {
    anchor_primary: PathBuf,
    anchor_backup: PathBuf,
    hmac_key: [u8; 32],
    start_timestamp_sec: i64,
    start_instant: Instant,
}

pub fn sanitize_product_code(code: &str) -> String {
    code.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

pub fn system_now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl HighWaterMarkStore {
    pub fn new(storage_dir: &Path, product_code: &str, secret_salt: &str) -> LicenseResult<Self> {
        fs::create_dir_all(storage_dir)
            .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("create storage dir: {e}")))?;
        let safe = sanitize_product_code(product_code);
        let mut hasher = Sha256::new();
        hasher.update(format!("{secret_salt}|{product_code}").as_bytes());
        let digest = hasher.finalize();
        let mut hmac_key = [0u8; 32];
        hmac_key.copy_from_slice(&digest);

        Ok(Self {
            anchor_primary: storage_dir.join(format!(".hwm_{safe}.dat")),
            anchor_backup: storage_dir.join(format!(".hwm_{safe}.bak")),
            hmac_key,
            start_timestamp_sec: system_now_unix(),
            start_instant: Instant::now(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_and_advance(
        &self,
        wall_now_sec: i64,
        _lic_id: &str,
        revision: i32,
        rev_seq: i64,
        skew_tolerance_sec: i64,
        app_build_time_unix: Option<i64>,
        issued_at_sec: i64,
        check_in_process_monotonic: bool,
    ) -> LicenseResult<i64> {
        let mut min_floor = issued_at_sec;
        if let Some(bt) = app_build_time_unix {
            if bt > min_floor {
                min_floor = bt;
            }
        }
        if wall_now_sec < min_floor - skew_tolerance_sec {
            return Err(LicenseError::new(
                codes::CLOCK_ROLLBACK_DETECTED,
                "system clock is earlier than license issuance or application build timestamp",
            ));
        }

        let monotonic_now = if check_in_process_monotonic {
            let elapsed = self.start_instant.elapsed().as_secs() as i64;
            let mono = self.start_timestamp_sec + elapsed;
            if wall_now_sec < mono - skew_tolerance_sec {
                return Err(LicenseError::new(
                    codes::CLOCK_ROLLBACK_DETECTED,
                    "in-process monotonic clock detected wall-clock rollback",
                ));
            }
            mono
        } else {
            wall_now_sec
        };

        let existing = self.load_and_verify()?;
        if let Some(ref rec) = existing {
            if wall_now_sec < rec.last_seen_ts - skew_tolerance_sec {
                return Err(LicenseError::new(
                    codes::CLOCK_ROLLBACK_DETECTED,
                    format!(
                        "wall clock ({wall_now_sec}) rolled back past high-water mark ({})",
                        rec.last_seen_ts
                    ),
                ));
            }
            if revision < rec.highest_revision {
                return Err(LicenseError::new(
                    codes::NONCE_REPLAY_OR_SIG_INVALID,
                    format!(
                        "license revision rollback rejected ({revision} < {})",
                        rec.highest_revision
                    ),
                ));
            }
        }

        let prev_ts = existing.as_ref().map(|r| r.last_seen_ts).unwrap_or(0);
        let prev_rev_seq = existing.as_ref().map(|r| r.max_revocation_seq).unwrap_or(0);
        let prev_rev = existing.as_ref().map(|r| r.highest_revision).unwrap_or(0);

        let effective_now = wall_now_sec.max(monotonic_now.max(prev_ts));
        let mut updated = HwmRecord {
            last_seen_ts: effective_now,
            max_revocation_seq: rev_seq.max(prev_rev_seq),
            highest_revision: revision.max(prev_rev),
            hmac: String::new(),
        };
        updated.hmac = self.compute_hmac(&updated);
        self.save(&updated)?;
        Ok(effective_now)
    }

    pub fn get_last_seen_timestamp(&self) -> LicenseResult<i64> {
        Ok(self.load_and_verify()?.map(|r| r.last_seen_ts).unwrap_or(0))
    }

    fn load_and_verify(&self) -> LicenseResult<Option<HwmRecord>> {
        let p_exists = self.anchor_primary.exists();
        let b_exists = self.anchor_backup.exists();
        let rec_primary = self.try_read(&self.anchor_primary);
        let rec_backup = self.try_read(&self.anchor_backup);

        if p_exists && rec_primary.is_none() {
            return Err(LicenseError::new(
                codes::CLOCK_ROLLBACK_DETECTED,
                "primary high-water mark anchor tampered or corrupted",
            ));
        }
        if b_exists && rec_backup.is_none() {
            return Err(LicenseError::new(
                codes::CLOCK_ROLLBACK_DETECTED,
                "backup high-water mark anchor tampered or corrupted",
            ));
        }
        if p_exists ^ b_exists {
            return Err(LicenseError::new(
                codes::CLOCK_ROLLBACK_DETECTED,
                "high-water mark anchor mismatch (possible deletion tampering)",
            ));
        }

        match (rec_primary, rec_backup) {
            (None, _) => Ok(None),
            (Some(p), Some(b)) => {
                if p.last_seen_ts >= b.last_seen_ts {
                    Ok(Some(p))
                } else {
                    Ok(Some(b))
                }
            }
            (Some(p), None) => Ok(Some(p)),
        }
    }

    fn try_read(&self, path: &Path) -> Option<HwmRecord> {
        let json = fs::read_to_string(path).ok()?;
        let rec: HwmRecord = serde_json::from_str(&json).ok()?;
        let expected = self.compute_hmac(&rec);
        let eq = expected.len() == rec.hmac.len()
            && bool::from(expected.as_bytes().ct_eq(rec.hmac.as_bytes()));
        if eq {
            Some(rec)
        } else {
            None
        }
    }

    fn save(&self, rec: &HwmRecord) -> LicenseResult<()> {
        let json = serde_json::to_string(rec)
            .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("serialize HWM: {e}")))?;
        fs::write(&self.anchor_primary, &json)
            .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("write HWM primary: {e}")))?;
        fs::write(&self.anchor_backup, &json)
            .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("write HWM backup: {e}")))?;
        Ok(())
    }

    fn compute_hmac(&self, rec: &HwmRecord) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts any key length");
        let msg = format!(
            "{}|{}|{}",
            rec.last_seen_ts, rec.max_revocation_seq, rec.highest_revision
        );
        mac.update(msg.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}
