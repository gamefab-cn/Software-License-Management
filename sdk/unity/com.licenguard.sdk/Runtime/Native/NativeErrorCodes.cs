using System;

namespace LicenGuard.Unity
{
    public static class NativeErrorCodes
    {
        public const string Ok = "OK";
        public const string LicNotFound = "LIC_NOT_FOUND";
        public const string LicExpired = "LIC_EXPIRED";
        public const string LicNotYetValid = "LIC_NOT_YET_VALID";
        public const string LicMaintenanceExpired = "LIC_MAINTENANCE_EXPIRED";
        public const string LicRevoked = "LIC_REVOKED";
        public const string LicSuspended = "LIC_SUSPENDED";
        public const string SeatLimitExceeded = "SEAT_LIMIT_EXCEEDED";
        public const string RehostLimitExceeded = "REHOST_LIMIT_EXCEEDED";
        public const string FingerprintMismatch = "FINGERPRINT_MISMATCH";
        public const string ClockRollbackDetected = "CLOCK_ROLLBACK_DETECTED";
        public const string NonceReplayOrSigInvalid = "NONCE_REPLAY_OR_SIG_INVALID";
        public const string TombstoneBlocked = "LICENSE_TOMBSTONED";
        public const string QuotaExceeded = "QUOTA_EXCEEDED";
        public const string NotActivated = "NOT_ACTIVATED";
        public const string KeyNotFound = "KEY_NOT_FOUND";
        public const string FeatureNotEnabled = "FEATURE_NOT_ENABLED";
        public const string DecryptionFailed = "DECRYPTION_FAILED";
        public const string InvalidArgument = "INVALID_ARGUMENT";
        public const string InternalError = "INTERNAL_ERROR";
    }

    public sealed class LicenseException : Exception
    {
        public string Code { get; }

        public LicenseException(string code, string message) : base(code + ": " + message)
        {
            Code = code ?? NativeErrorCodes.InternalError;
        }
    }
}
