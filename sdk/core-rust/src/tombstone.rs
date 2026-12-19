use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

use crate::error::{codes, LicenseError, LicenseResult};
use crate::hwm::sanitize_product_code;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TombstoneRecord {
    entries: Vec<String>,
    hmac: String,
}

/// Dual-anchor HMAC-protected tombstone store preventing offline certificate re-import
/// or tampering/single-file deletion.
pub struct TombstoneStore {
    anchor_primary: PathBuf,
    anchor_backup: PathBuf,
    hmac_key: [u8; 32],
}

impl TombstoneStore {
    pub fn new(storage_dir: &Path, product_code: &str, secret_salt: &str) -> LicenseResult<Self> {
        fs::create_dir_all(storage_dir)
            .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("create storage dir: {e}")))?;
        let safe = sanitize_product_code(product_code);
        let mut hasher = Sha256::new();
        hasher.update(format!("{secret_salt}|tombstone|{product_code}").as_bytes());
        let digest = hasher.finalize();
        let mut hmac_key = [0u8; 32];
        hmac_key.copy_from_slice(&digest);

        Ok(Self {
            anchor_primary: storage_dir.join(format!(".tombstones_{safe}.dat")),
            anchor_backup: storage_dir.join(format!(".tombstones_{safe}.bak")),
            hmac_key,
        })
    }

    pub fn mark_deactivated(
        &self,
        lic_id: &str,
        activation_id: &str,
        revision: i32,
    ) -> LicenseResult<()> {
        let mut set = self.load_all_verified()?;
        let key = format!("{lic_id}:{activation_id}:{revision}");
        if set.insert(key) {
            let entries: Vec<String> = set.into_iter().collect();
            let hmac = self.compute_hmac(&entries);
            let rec = TombstoneRecord { entries, hmac };
            let json = serde_json::to_string(&rec).map_err(|e| {
                LicenseError::new(codes::INTERNAL_ERROR, format!("serialize tombstones: {e}"))
            })?;
            fs::write(&self.anchor_primary, &json).map_err(|e| {
                LicenseError::new(codes::INTERNAL_ERROR, format!("write tombstone primary: {e}"))
            })?;
            fs::write(&self.anchor_backup, &json).map_err(|e| {
                LicenseError::new(codes::INTERNAL_ERROR, format!("write tombstone backup: {e}"))
            })?;
        }
        Ok(())
    }

    pub fn is_tombstoned(
        &self,
        lic_id: &str,
        activation_id: &str,
        revision: i32,
    ) -> LicenseResult<bool> {
        let set = self.load_all_verified()?;
        Ok(set.contains(&format!("{lic_id}:{activation_id}:{revision}")))
    }

    fn load_all_verified(&self) -> LicenseResult<BTreeSet<String>> {
        let p_exists = self.anchor_primary.exists();
        let b_exists = self.anchor_backup.exists();
        let p_rec = self.try_read(&self.anchor_primary);
        let b_rec = self.try_read(&self.anchor_backup);

        if p_exists && p_rec.is_none() {
            return Err(LicenseError::new(
                codes::TOMBSTONE_BLOCKED,
                "primary tombstone store tampered or corrupted",
            ));
        }
        if b_exists && b_rec.is_none() {
            return Err(LicenseError::new(
                codes::TOMBSTONE_BLOCKED,
                "backup tombstone store tampered or corrupted",
            ));
        }
        if p_exists ^ b_exists {
            return Err(LicenseError::new(
                codes::TOMBSTONE_BLOCKED,
                "tombstone anchor mismatch (possible deletion tampering)",
            ));
        }

        let mut merged = BTreeSet::new();
        if let Some(p) = p_rec {
            merged.extend(p.entries);
        }
        if let Some(b) = b_rec {
            merged.extend(b.entries);
        }
        Ok(merged)
    }

    fn try_read(&self, path: &Path) -> Option<TombstoneRecord> {
        let json = fs::read_to_string(path).ok()?;
        let rec: TombstoneRecord = serde_json::from_str(&json).ok()?;
        let expected = self.compute_hmac(&rec.entries);
        let eq = expected.len() == rec.hmac.len()
            && bool::from(expected.as_bytes().ct_eq(rec.hmac.as_bytes()));
        if eq {
            Some(rec)
        } else {
            None
        }
    }

    fn compute_hmac(&self, entries: &[String]) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts any key length");
        let joined = entries.join("\n");
        mac.update(joined.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}
