using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LicenGuard.Sdk.Crypto;
using LicenGuard.Sdk.Models;
using LicenGuard.Sdk.Security;

namespace LicenGuard.Sdk;

/// <summary>
/// LicenGuard C# Client SDK implementing the 6-step verification pipeline:
/// 1) Parse LG1/PEM & version check
/// 2) Ed25519 signature verification against trusted keyring
/// 3) Tombstone / revocation & revision monotonicity check
/// 4) Time, maintenance_until, grace period & HWM anti-rollback check
/// 5) Weighted hardware fingerprint matching (>= fp_threshold)
/// 6) Immutable read-only LicenseContext exposure
/// </summary>
public sealed class LicenGuardClient : IDisposable
{
    private readonly SdkConfig _config;
    private readonly HttpClient _http;
    private readonly HighWaterMarkStore _hwmStore;
    private readonly TombstoneStore _tombstones;
    private readonly string _localLeasePath;

    private LicensePayload? _activePayload;
    private bool _inGracePeriod;

    public LicenGuardClient(SdkConfig config, HttpClient? httpClient = null)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
        if (string.IsNullOrWhiteSpace(config.ProductCode))
        {
            throw new ArgumentException("ProductCode is required", nameof(config));
        }

        _http = httpClient ?? new HttpClient
        {
            BaseAddress = new Uri(config.ServerUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(15)
        };
        if (_http.BaseAddress is null)
        {
            _http.BaseAddress = new Uri(config.ServerUrl.TrimEnd('/') + "/");
        }

        Directory.CreateDirectory(config.StorageDirectory);
        _hwmStore = new HighWaterMarkStore(config.StorageDirectory, config.ProductCode, config.HwmSecretSalt);
        _tombstones = new TombstoneStore(config.StorageDirectory, config.ProductCode);
        var safeProd = string.Concat(config.ProductCode.Select(c => char.IsLetterOrDigit(c) ? c : '_'));
        _localLeasePath = Path.Combine(config.StorageDirectory, $"lease_{safeProd}.lic");
    }

    public bool TryLoadCachedLicense(out LicenseStatus? status)
    {
        status = null;
        if (!File.Exists(_localLeasePath))
        {
            return false;
        }
        try
        {
            var token = File.ReadAllText(_localLeasePath);
            status = ValidateAndLoadToken(token, expectedNonce: null, serverNowOverride: null);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public async Task<LicenseStatus> ActivateOnlineAsync(string licenseKey, CancellationToken ct = default)
    {
        var nonce = GenerateNonce();
        var factors = CollectFactors();
        var reqBody = new
        {
            license_key = licenseKey,
            product_code = _config.ProductCode,
            app_version = _config.AppVersion,
            sdk_version = _config.SdkVersion,
            nonce,
            device = new
            {
                hostname = Environment.MachineName,
                os = RuntimeInformation.OSDescription,
                env = _config.EnvironmentType,
                fp_algorithm = "V2_WEIGHTED",
                fp_factors = factors
            }
        };

        var resp = await _http.PostAsJsonAsync("api/v1/client/activate", reqBody, ct);
        var envelope = await resp.Content.ReadFromJsonAsync<SignedEnvelope>(cancellationToken: ct)
            ?? throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Empty response envelope");

        Ed25519Verifier.VerifyResponseEnvelope(_config.PublicKeyring, envelope, nonce);
        if (!string.Equals(envelope.Code, ErrorCodes.Ok, StringComparison.Ordinal))
        {
            throw new LicenseException(envelope.Code, envelope.Message ?? "Activation failed");
        }

        var data = Ed25519Verifier.DecodeEnvelopePayload<ActivateResponseData>(envelope);
        var status = ValidateAndLoadToken(data.SignedLease, expectedNonce: nonce, serverNowOverride: envelope.ServerTime);
        await File.WriteAllTextAsync(_localLeasePath, data.SignedLease, ct);
        return status;
    }

    public async Task<LicenseStatus> HeartbeatAsync(CancellationToken ct = default)
    {
        if (_activePayload is null)
        {
            throw new LicenseException(ErrorCodes.NotActivated, "No active license loaded");
        }

        var nonce = GenerateNonce();
        var factors = CollectFactors();
        var reqBody = new
        {
            lic_id = _activePayload.LicId,
            activation_id = _activePayload.Binding.ActivationId,
            product_code = _config.ProductCode,
            revision = _activePayload.Revision,
            app_version = _config.AppVersion,
            sdk_version = _config.SdkVersion,
            env = _config.EnvironmentType,
            nonce,
            fp_factors = factors
        };

        try
        {
            var resp = await _http.PostAsJsonAsync("api/v1/client/heartbeat", reqBody, ct);
            var envelope = await resp.Content.ReadFromJsonAsync<SignedEnvelope>(cancellationToken: ct)
                ?? throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Empty heartbeat envelope");

            Ed25519Verifier.VerifyResponseEnvelope(_config.PublicKeyring, envelope, nonce);
            if (!string.Equals(envelope.Code, ErrorCodes.Ok, StringComparison.Ordinal))
            {
                if (envelope.Code is ErrorCodes.LicRevoked or ErrorCodes.LicSuspended or ErrorCodes.LicExpired)
                {
                    ClearLocalLease();
                }
                throw new LicenseException(envelope.Code, envelope.Message ?? "Heartbeat rejected");
            }

            var data = Ed25519Verifier.DecodeEnvelopePayload<HeartbeatResponseData>(envelope);
            var status = ValidateAndLoadToken(data.SignedLease, expectedNonce: nonce, serverNowOverride: envelope.ServerTime);
            await File.WriteAllTextAsync(_localLeasePath, data.SignedLease, ct);
            return status;
        }
        catch (HttpRequestException)
        {
            // Network unreachable -> fall back to local grace period verification
            var currentToken = await File.ReadAllTextAsync(_localLeasePath, ct);
            return ValidateAndLoadToken(currentToken, expectedNonce: null, serverNowOverride: null);
        }
    }

    public MachineRequest ExportMachineRequest()
    {
        var now = GetNow().ToUnixTimeSeconds();
        return new MachineRequest
        {
            SchemaVersion = "1.0",
            ProductCode = _config.ProductCode,
            AppVersion = _config.AppVersion,
            SDKVersion = _config.SdkVersion,
            Hostname = Environment.MachineName,
            OSInfo = RuntimeInformation.OSDescription,
            Env = _config.EnvironmentType,
            FPAlgorithm = "V2_WEIGHTED",
            FPFactors = CollectFactors(),
            GeneratedAt = now
        };
    }

    public string ExportMachineRequestJson()
    {
        return JsonSerializer.Serialize(ExportMachineRequest(), new JsonSerializerOptions { WriteIndented = true });
    }

    public LicenseStatus ImportOfflineLicense(string licContentOrPem)
    {
        var status = ValidateAndLoadToken(licContentOrPem, expectedNonce: null, serverNowOverride: null);
        File.WriteAllText(_localLeasePath, licContentOrPem);
        return status;
    }

    public async Task DeactivateOnlineAsync(CancellationToken ct = default)
    {
        if (_activePayload is null)
        {
            throw new LicenseException(ErrorCodes.NotActivated, "No active license to deactivate");
        }
        var nonce = GenerateNonce();
        var reqBody = new
        {
            lic_id = _activePayload.LicId,
            activation_id = _activePayload.Binding.ActivationId,
            product_code = _config.ProductCode,
            env = _config.EnvironmentType,
            nonce,
            fp_factors = CollectFactors()
        };

        var resp = await _http.PostAsJsonAsync("api/v1/client/deactivate", reqBody, ct);
        var envelope = await resp.Content.ReadFromJsonAsync<SignedEnvelope>(cancellationToken: ct)
            ?? throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Empty deactivate envelope");

        Ed25519Verifier.VerifyResponseEnvelope(_config.PublicKeyring, envelope, nonce);
        if (!string.Equals(envelope.Code, ErrorCodes.Ok, StringComparison.Ordinal))
        {
            throw new LicenseException(envelope.Code, envelope.Message ?? "Deactivate failed");
        }

        _tombstones.MarkDeactivated(_activePayload.LicId, _activePayload.Binding.ActivationId, _activePayload.Revision);
        ClearLocalLease();
    }

    public DeactivationReceipt DeactivateOffline()
    {
        if (_activePayload is null)
        {
            throw new LicenseException(ErrorCodes.NotActivated, "No active license to deactivate");
        }
        var factors = CollectFactors();
        var now = GetNow().ToUnixTimeSeconds();
        var hwm = _hwmStore.GetLastSeenTimestamp();

        _tombstones.MarkDeactivated(_activePayload.LicId, _activePayload.Binding.ActivationId, _activePayload.Revision);
        var digestInput = Encoding.UTF8.GetBytes($"{_activePayload.LicId}|{_activePayload.Binding.ActivationId}|{_activePayload.Revision}|{now}|{factors.BoardUuid}");
        var digest = Convert.ToHexStringLower(SHA256.HashData(digestInput));

        var receipt = new DeactivationReceipt
        {
            SchemaVersion = "1.0",
            LicId = _activePayload.LicId,
            ActivationId = _activePayload.Binding.ActivationId,
            ProductCode = _config.ProductCode,
            Env = _config.EnvironmentType,
            FPFactors = factors,
            HighWaterMark = Math.Max(hwm, now),
            DeactivatedAt = now,
            ReceiptDigest = digest
        };

        ClearLocalLease();
        return receipt;
    }

    public string DeactivateOfflineJson()
    {
        return JsonSerializer.Serialize(DeactivateOffline(), new JsonSerializerOptions { WriteIndented = true });
    }

    public bool HasFeature(string featureKey)
    {
        if (_activePayload is null)
        {
            return false;
        }
        return _activePayload.Features.TryGetValue(featureKey, out var enabled) && enabled;
    }

    public bool TryGetQuota(string quotaKey, out long value)
    {
        if (_activePayload is not null && _activePayload.Quotas.TryGetValue(quotaKey, out value))
        {
            return true;
        }
        value = 0;
        return false;
    }

    public void CheckQuota(string quotaKey, long currentUsage)
    {
        if (_activePayload is null)
        {
            throw new LicenseException(ErrorCodes.NotActivated, "No active license");
        }
        if (_activePayload.Quotas.TryGetValue(quotaKey, out var limit) && currentUsage > limit)
        {
            throw new LicenseException(ErrorCodes.QuotaExceeded, $"Quota '{quotaKey}' exceeded: usage {currentUsage} > limit {limit}");
        }
    }

    public LicenseStatus GetStatus()
    {
        if (_activePayload is null)
        {
            return new LicenseStatus { IsValid = false };
        }
        return BuildStatus(_activePayload, _inGracePeriod);
    }

    /// <summary>
    /// Executes the deterministic 6-step verification pipeline on any LG1/PEM license token.
    /// </summary>
    public LicenseStatus ValidateAndLoadToken(string rawOrPemToken, string? expectedNonce, long? serverNowOverride)
    {
        // Step 1 & 2: Parse token, check trusted kid, and verify Ed25519 signature over domain-prefixed payload
        var payload = Ed25519Verifier.VerifyLicenseToken(_config.PublicKeyring, rawOrPemToken);

        if (!string.Equals(payload.Product.Code, _config.ProductCode, StringComparison.OrdinalIgnoreCase))
        {
            throw new LicenseException(ErrorCodes.LicNotFound, $"License product '{payload.Product.Code}' does not match '{_config.ProductCode}'");
        }
        if (!string.IsNullOrEmpty(expectedNonce) && !string.Equals(payload.Nonce, expectedNonce, StringComparison.Ordinal))
        {
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "License token nonce mismatch");
        }

        // Step 3: Tombstone check (prevents re-importing an offline-deactivated certificate)
        if (_tombstones.IsTombstoned(payload.LicId, payload.Binding.ActivationId, payload.Revision))
        {
            throw new LicenseException(ErrorCodes.TombstoneBlocked, "This certificate was permanently deactivated on this machine");
        }

        // Step 4: Time, maintenance_until, lease/grace period & HWM anti-rollback check
        var nowSec = serverNowOverride ?? GetNow().ToUnixTimeSeconds();
        var effectiveNow = _hwmStore.ValidateAndAdvance(
            nowSec,
            payload.LicId,
            payload.Revision,
            payload.RevocationSeq,
            _config.ClockSkewToleranceSeconds,
            _config.AppBuildTime,
            payload.Iat);

        if (effectiveNow < payload.Nbf - _config.ClockSkewToleranceSeconds)
        {
            throw new LicenseException(ErrorCodes.LicNotYetValid, "License not yet valid (nbf)");
        }

        if (payload.MaintenanceUntil.HasValue && _config.AppBuildTime.HasValue)
        {
            if (_config.AppBuildTime.Value.ToUnixTimeSeconds() > payload.MaintenanceUntil.Value)
            {
                throw new LicenseException(ErrorCodes.LicMaintenanceExpired, "Application build date exceeds license maintenance_until");
            }
        }

        var inGrace = false;
        if (payload.Exp.HasValue && effectiveNow > payload.Exp.Value)
        {
            if (payload.GracePeriodSec > 0 && effectiveNow <= payload.Exp.Value + payload.GracePeriodSec)
            {
                inGrace = true;
            }
            else
            {
                throw new LicenseException(ErrorCodes.LicExpired, "License has expired");
            }
        }

        if (payload.LeaseExp.HasValue && effectiveNow > payload.LeaseExp.Value)
        {
            if (payload.GracePeriodSec > 0 && effectiveNow <= payload.LeaseExp.Value + payload.GracePeriodSec)
            {
                inGrace = true;
            }
            else
            {
                throw new LicenseException(ErrorCodes.LicExpired, "Online lease expired and grace period exhausted");
            }
        }

        // Step 5: Weighted hardware fingerprint matching
        var currentFactors = CollectFactors();
        var score = FingerprintMatcher.MatchScore(payload.Binding.Env, payload.Binding.FpFactors, currentFactors);
        var threshold = payload.Binding.FpThreshold > 0 ? payload.Binding.FpThreshold : 70;
        if (score < threshold)
        {
            throw new LicenseException(ErrorCodes.FingerprintMismatch, $"Hardware fingerprint score {score} < threshold {threshold}");
        }

        // Step 6: Atomically publish read-only LicenseContext
        _activePayload = payload;
        _inGracePeriod = inGrace;
        return BuildStatus(payload, inGrace);
    }

    private void ClearLocalLease()
    {
        _activePayload = null;
        _inGracePeriod = false;
        if (File.Exists(_localLeasePath))
        {
            File.Delete(_localLeasePath);
        }
    }

    private DateTimeOffset GetNow() => _config.ClockProvider?.Invoke() ?? DateTimeOffset.UtcNow;

    private FingerprintFactors CollectFactors() =>
        _config.FingerprintProvider?.Invoke() ?? HardwareFingerprintCollector.Collect(_config.ProductCode, _config.EnvironmentType);

    private static string GenerateNonce()
    {
        Span<byte> buf = stackalloc byte[16];
        RandomNumberGenerator.Fill(buf);
        return Convert.ToHexStringLower(buf);
    }

    private static LicenseStatus BuildStatus(LicensePayload p, bool inGrace) => new()
    {
        IsValid = true,
        InGracePeriod = inGrace,
        LicId = p.LicId,
        ActivationId = p.Binding.ActivationId,
        Edition = p.Product.Edition,
        Mode = p.Mode,
        Revision = p.Revision,
        ExpiresAt = p.Exp.HasValue ? DateTimeOffset.FromUnixTimeSeconds(p.Exp.Value) : null,
        LeaseExpiresAt = p.LeaseExp.HasValue ? DateTimeOffset.FromUnixTimeSeconds(p.LeaseExp.Value) : null,
        MaintenanceUntil = p.MaintenanceUntil.HasValue ? DateTimeOffset.FromUnixTimeSeconds(p.MaintenanceUntil.Value) : null,
        Features = new Dictionary<string, bool>(p.Features),
        Quotas = new Dictionary<string, long>(p.Quotas),
        CustomerName = p.Customer.Name
    };

    public void Dispose()
    {
        _http.Dispose();
    }
}
