using System.Text;
using System.Text.Json;
using LicenGuard.Sdk.Crypto;
using LicenGuard.Sdk.Models;
using LicenGuard.Sdk.Security;
using Xunit;

namespace LicenGuard.Sdk.Tests;

public sealed class SdkSecurityAndVectorTests : IDisposable
{
    private readonly string _tempDir;

    public SdkSecurityAndVectorTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "licenguard_tests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup issues
        }
    }

    private sealed class VectorFile
    {
        public string product_code { get; set; } = string.Empty;
        public string kid { get; set; } = string.Empty;
        public string public_key_raw_b64 { get; set; } = string.Empty;
        public string public_key_pem { get; set; } = string.Empty;
        public Dictionary<string, string> factor_inputs { get; set; } = new();
        public Dictionary<string, string> expected_factor_hashes { get; set; } = new();
        public LicensePayload payload { get; set; } = new();
        public string expected_canonical_json { get; set; } = string.Empty;
        public string valid_token { get; set; } = string.Empty;
        public string valid_pem_token { get; set; } = string.Empty;
        public string tampered_token { get; set; } = string.Empty;
        public SignedEnvelope valid_envelope { get; set; } = new();
    }

    private static VectorFile LoadVector()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "sdk", "test-vectors", "ed25519-v1.json");
            if (File.Exists(candidate))
            {
                return JsonSerializer.Deserialize<VectorFile>(File.ReadAllText(candidate))!;
            }
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate sdk/test-vectors/ed25519-v1.json");
    }

    [Fact]
    public void CrossLanguageVector_CanonicalJson_And_HardwareHash_MatchGoExactly()
    {
        var vec = LoadVector();

        var canonical = Encoding.UTF8.GetString(CanonicalJson.Canonicalize(vec.payload));
        Assert.Equal(vec.expected_canonical_json, canonical);

        foreach (var (factor, raw) in vec.factor_inputs)
        {
            var got = HardwareFingerprintCollector.ComputeFactorHash(vec.product_code, factor, raw);
            Assert.Equal(vec.expected_factor_hashes[factor], got);
        }
    }

    [Fact]
    public void CrossLanguageVector_Ed25519_VerifyTokenAndEnvelope()
    {
        var vec = LoadVector();
        var keyringRaw = new Dictionary<string, string> { [vec.kid] = vec.public_key_raw_b64 };
        var keyringPem = new Dictionary<string, string> { [vec.kid] = vec.public_key_pem };

        var p1 = Ed25519Verifier.VerifyLicenseToken(keyringRaw, vec.valid_token);
        Assert.Equal(vec.payload.LicId, p1.LicId);
        Assert.True(p1.Features["ai_copilot"]);

        var p2 = Ed25519Verifier.VerifyLicenseToken(keyringPem, vec.valid_pem_token);
        Assert.Equal(vec.payload.LicId, p2.LicId);

        // Tampered token must fail
        var ex = Assert.Throws<LicenseException>(() => Ed25519Verifier.VerifyLicenseToken(keyringRaw, vec.tampered_token));
        Assert.Equal(ErrorCodes.NonceReplayOrSigInvalid, ex.Code);

        // Envelope verification with matching nonce passes; wrong nonce fails
        Ed25519Verifier.VerifyResponseEnvelope(keyringRaw, vec.valid_envelope, vec.valid_envelope.Nonce);
        var replayEx = Assert.Throws<LicenseException>(() =>
            Ed25519Verifier.VerifyResponseEnvelope(keyringRaw, vec.valid_envelope, "wrong-nonce"));
        Assert.Equal(ErrorCodes.NonceReplayOrSigInvalid, replayEx.Code);
    }

    [Fact]
    public void SixStepPipeline_Validates_GracePeriod_Maintenance_Fingerprint_Rollback_And_Tombstone()
    {
        var vec = LoadVector();
        var fakeNow = DateTimeOffset.FromUnixTimeSeconds(1800000000);
        FingerprintFactors activeFp = new()
        {
            BoardUuid = vec.expected_factor_hashes["board_uuid"],
            DiskSerial = vec.expected_factor_hashes["disk_serial"],
            CpuSig = vec.expected_factor_hashes["cpu_sig"],
            MacSet = [vec.expected_factor_hashes["mac"]]
        };

        var cfg = new SdkConfig
        {
            ProductCode = vec.product_code,
            PublicKeyring = new Dictionary<string, string> { [vec.kid] = vec.public_key_raw_b64 },
            StorageDirectory = _tempDir,
            AppBuildTime = DateTimeOffset.FromUnixTimeSeconds(1800000000),
            ClockProvider = () => fakeNow,
            FingerprintProvider = () => activeFp
        };

        using var client = new LicenGuardClient(cfg);

        // 1. Valid import succeeds
        var status = client.ImportOfflineLicense(vec.valid_pem_token);
        Assert.True(status.IsValid);
        Assert.False(status.InGracePeriod);
        Assert.True(client.HasFeature("ai_copilot"));
        Assert.False(client.HasFeature("audit_export"));
        client.CheckQuota("max_users", 150);
        var quotaEx = Assert.Throws<LicenseException>(() => client.CheckQuota("max_users", 201));
        Assert.Equal(ErrorCodes.QuotaExceeded, quotaEx.Code);

        // 2. Changed NIC MAC only => 80 >= 70 => still passes
        activeFp.MacSet = [HardwareFingerprintCollector.ComputeFactorHash(vec.product_code, "mac", "11:22:33:44:55:66")];
        var nicChangedStatus = client.ValidateAndLoadToken(vec.valid_token, null, null);
        Assert.True(nicChangedStatus.IsValid);

        // 3. Changed Motherboard + Disk => 40 < 70 => FINGERPRINT_MISMATCH
        var originalBoard = activeFp.BoardUuid;
        activeFp.BoardUuid = "sha256:other_board";
        activeFp.DiskSerial = "sha256:other_disk";
        var fpEx = Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(vec.valid_token, null, null));
        Assert.Equal(ErrorCodes.FingerprintMismatch, fpEx.Code);
        activeFp.BoardUuid = originalBoard;
        activeFp.DiskSerial = vec.expected_factor_hashes["disk_serial"];

        // 4. Grace Period: advance clock 2 days past Exp (1893456000) within 7-day grace
        fakeNow = DateTimeOffset.FromUnixTimeSeconds(1893456000 + 2 * 86400);
        var graceStatus = client.ValidateAndLoadToken(vec.valid_token, null, null);
        Assert.True(graceStatus.InGracePeriod);

        // 5. Clock rollback attack: turn clock backward 10 days -> CLOCK_ROLLBACK_DETECTED
        fakeNow = DateTimeOffset.FromUnixTimeSeconds(1893456000 - 10 * 86400);
        var rbEx = Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(vec.valid_token, null, null));
        Assert.Equal(ErrorCodes.ClockRollbackDetected, rbEx.Code);

        // 6. Past grace period -> LIC_EXPIRED
        fakeNow = DateTimeOffset.FromUnixTimeSeconds(1893456000 + 8 * 86400);
        var expEx = Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(vec.valid_token, null, null));
        Assert.Equal(ErrorCodes.LicExpired, expEx.Code);

        // 7. Offline deactivate writes tombstone & blocks re-importing old certificate
        var clientDir2 = Path.Combine(_tempDir, "tombstone_case");
        var now2 = DateTimeOffset.FromUnixTimeSeconds(1800000000);
        using var client2 = new LicenGuardClient(new SdkConfig
        {
            ProductCode = vec.product_code,
            PublicKeyring = new Dictionary<string, string> { [vec.kid] = vec.public_key_raw_b64 },
            StorageDirectory = clientDir2,
            ClockProvider = () => now2,
            FingerprintProvider = () => activeFp
        });
        client2.ImportOfflineLicense(vec.valid_pem_token);
        var receipt = client2.DeactivateOffline();
        Assert.False(string.IsNullOrEmpty(receipt.ReceiptDigest));

        var tombEx = Assert.Throws<LicenseException>(() => client2.ImportOfflineLicense(vec.valid_pem_token));
        Assert.Equal(ErrorCodes.TombstoneBlocked, tombEx.Code);
    }
}
