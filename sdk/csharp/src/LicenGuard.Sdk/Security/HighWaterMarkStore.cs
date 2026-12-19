using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LicenGuard.Sdk.Models;

namespace LicenGuard.Sdk.Security;

public sealed class HighWaterMarkStore
{
    private readonly string _anchorPrimary;
    private readonly string _anchorBackup;
    private readonly byte[] _hmacKey;
    private readonly long _startTimestampSec;
    private readonly long _startStopwatchTicks;

    public HighWaterMarkStore(string storageDir, string productCode, string secretSalt)
    {
        Directory.CreateDirectory(storageDir);
        var safeProd = string.Concat(productCode.Select(c => char.IsLetterOrDigit(c) ? c : '_'));
        _anchorPrimary = Path.Combine(storageDir, $".hwm_{safeProd}.dat");
        _anchorBackup = Path.Combine(storageDir, $".hwm_{safeProd}.bak");
        _hmacKey = SHA256.HashData(Encoding.UTF8.GetBytes($"{secretSalt}|{productCode}"));
        _startTimestampSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        _startStopwatchTicks = Stopwatch.GetTimestamp();
    }

    private sealed class HwmRecord
    {
        public long LastSeenTs { get; set; }
        public long MaxRevocationSeq { get; set; }
        public int HighestRevision { get; set; }
        public string Hmac { get; set; } = string.Empty;
    }

    public long ValidateAndAdvance(long wallNowSec, string licId, int revision, long revSeq, int skewToleranceSec, DateTimeOffset? appBuildTime, long issuedAtSec)
    {
        // Enforce floor against build time and issued time
        var minFloor = issuedAtSec;
        if (appBuildTime.HasValue && appBuildTime.Value.ToUnixTimeSeconds() > minFloor)
        {
            minFloor = appBuildTime.Value.ToUnixTimeSeconds();
        }
        if (wallNowSec < minFloor - skewToleranceSec)
        {
            throw new LicenseException(ErrorCodes.ClockRollbackDetected, "System clock is earlier than license issuance or application build timestamp");
        }

        // Monotonic elapsed time within current process lifetime
        var elapsedSec = (long)Stopwatch.GetElapsedTime(_startStopwatchTicks).TotalSeconds;
        var monotonicNow = _startTimestampSec + elapsedSec;
        if (wallNowSec < monotonicNow - skewToleranceSec)
        {
            throw new LicenseException(ErrorCodes.ClockRollbackDetected, "In-process monotonic clock detected wall-clock rollback");
        }

        var existing = LoadAndVerify();
        if (existing is not null)
        {
            if (wallNowSec < existing.LastSeenTs - skewToleranceSec)
            {
                throw new LicenseException(ErrorCodes.ClockRollbackDetected, $"Wall clock ({wallNowSec}) rolled back past high-water mark ({existing.LastSeenTs})");
            }
            if (revision < existing.HighestRevision)
            {
                throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, $"License revision rollback rejected ({revision} < {existing.HighestRevision})");
            }
        }

        var effectiveNow = Math.Max(wallNowSec, Math.Max(monotonicNow, existing?.LastSeenTs ?? 0));
        var updated = new HwmRecord
        {
            LastSeenTs = effectiveNow,
            MaxRevocationSeq = Math.Max(revSeq, existing?.MaxRevocationSeq ?? 0),
            HighestRevision = Math.Max(revision, existing?.HighestRevision ?? 0)
        };
        updated.Hmac = ComputeHmac(updated);
        Save(updated);
        return effectiveNow;
    }

    public long GetLastSeenTimestamp()
    {
        return LoadAndVerify()?.LastSeenTs ?? 0;
    }

    private HwmRecord? LoadAndVerify()
    {
        var recPrimary = TryRead(_anchorPrimary);
        var recBackup = TryRead(_anchorBackup);

        if (File.Exists(_anchorPrimary) && recPrimary is null)
        {
            throw new LicenseException(ErrorCodes.ClockRollbackDetected, "Primary high-water mark anchor tampered or corrupted");
        }
        if (File.Exists(_anchorBackup) && recBackup is null)
        {
            throw new LicenseException(ErrorCodes.ClockRollbackDetected, "Backup high-water mark anchor tampered or corrupted");
        }
        if (File.Exists(_anchorPrimary) ^ File.Exists(_anchorBackup))
        {
            throw new LicenseException(ErrorCodes.ClockRollbackDetected, "High-water mark anchor mismatch (possible deletion tampering)");
        }

        if (recPrimary is null)
        {
            return null;
        }
        return recPrimary.LastSeenTs >= (recBackup?.LastSeenTs ?? 0) ? recPrimary : recBackup;
    }

    private HwmRecord? TryRead(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }
        try
        {
            var json = File.ReadAllText(path);
            var rec = JsonSerializer.Deserialize<HwmRecord>(json);
            if (rec is null)
            {
                return null;
            }
            var expected = ComputeHmac(rec);
            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(expected),
                Encoding.UTF8.GetBytes(rec.Hmac)))
            {
                return null;
            }
            return rec;
        }
        catch
        {
            return null;
        }
    }

    private void Save(HwmRecord rec)
    {
        var json = JsonSerializer.Serialize(rec);
        File.WriteAllText(_anchorPrimary, json);
        File.WriteAllText(_anchorBackup, json);
    }

    private string ComputeHmac(HwmRecord rec)
    {
        var msg = Encoding.UTF8.GetBytes($"{rec.LastSeenTs}|{rec.MaxRevocationSeq}|{rec.HighestRevision}");
        return Convert.ToHexStringLower(HMACSHA256.HashData(_hmacKey, msg));
    }
}
