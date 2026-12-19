using System.Text.Json.Serialization;

namespace LicenGuard.Sdk.Models;

public sealed class FingerprintFactors
{
    [JsonPropertyName("board_uuid")]
    public string BoardUuid { get; set; } = string.Empty;

    [JsonPropertyName("disk_serial")]
    public string DiskSerial { get; set; } = string.Empty;

    [JsonPropertyName("cpu_sig")]
    public string CpuSig { get; set; } = string.Empty;

    [JsonPropertyName("mac_set")]
    public List<string> MacSet { get; set; } = [];

    [JsonPropertyName("vm_uuid")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? VmUuid { get; set; }

    [JsonPropertyName("machine_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MachineId { get; set; }
}

public sealed class PayloadCustomer
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;
}

public sealed class PayloadProduct
{
    [JsonPropertyName("code")]
    public string Code { get; set; } = string.Empty;

    [JsonPropertyName("edition")]
    public string Edition { get; set; } = string.Empty;
}

public sealed class PayloadBinding
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "NODE_LOCKED";

    [JsonPropertyName("max_activations")]
    public int MaxActivations { get; set; }

    [JsonPropertyName("activation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public string ActivationId { get; set; } = string.Empty;

    [JsonPropertyName("fp_algorithm")]
    public string FpAlgorithm { get; set; } = "V2_WEIGHTED";

    [JsonPropertyName("fp_threshold")]
    public int FpThreshold { get; set; } = 70;

    [JsonPropertyName("fp_factors")]
    public FingerprintFactors FpFactors { get; set; } = new();

    [JsonPropertyName("env")]
    public string Env { get; set; } = "PHYSICAL";
}

public sealed class LicensePayload
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = "1.0";

    [JsonPropertyName("lic_id")]
    public string LicId { get; set; } = string.Empty;

    [JsonPropertyName("revision")]
    public int Revision { get; set; }

    [JsonPropertyName("kid")]
    public string Kid { get; set; } = string.Empty;

    [JsonPropertyName("alg")]
    public string Alg { get; set; } = "Ed25519";

    [JsonPropertyName("iss")]
    public string Iss { get; set; } = string.Empty;

    [JsonPropertyName("iat")]
    public long Iat { get; set; }

    [JsonPropertyName("nbf")]
    public long Nbf { get; set; }

    [JsonPropertyName("exp")]
    public long? Exp { get; set; }

    [JsonPropertyName("lease_exp")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? LeaseExp { get; set; }

    [JsonPropertyName("maintenance_until")]
    public long? MaintenanceUntil { get; set; }

    [JsonPropertyName("grace_period_sec")]
    public int GracePeriodSec { get; set; }

    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "HYBRID";

    [JsonPropertyName("customer")]
    public PayloadCustomer Customer { get; set; } = new();

    [JsonPropertyName("product")]
    public PayloadProduct Product { get; set; } = new();

    [JsonPropertyName("binding")]
    public PayloadBinding Binding { get; set; } = new();

    [JsonPropertyName("features")]
    public Dictionary<string, bool> Features { get; set; } = new();

    [JsonPropertyName("quotas")]
    public Dictionary<string, long> Quotas { get; set; } = new();

    [JsonPropertyName("revocation_seq")]
    public long RevocationSeq { get; set; }

    [JsonPropertyName("nonce")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Nonce { get; set; }
}

public sealed class SignedEnvelope
{
    [JsonPropertyName("envelope_version")]
    public string EnvelopeVersion { get; set; } = string.Empty;

    [JsonPropertyName("code")]
    public string Code { get; set; } = string.Empty;

    [JsonPropertyName("message")]
    public string? Message { get; set; }

    [JsonPropertyName("server_time")]
    public long ServerTime { get; set; }

    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = string.Empty;

    [JsonPropertyName("payload_b64")]
    public string PayloadB64 { get; set; } = string.Empty;

    [JsonPropertyName("envelope_alg")]
    public string EnvelopeAlg { get; set; } = string.Empty;

    [JsonPropertyName("envelope_kid")]
    public string EnvelopeKid { get; set; } = string.Empty;

    [JsonPropertyName("envelope_sig")]
    public string EnvelopeSig { get; set; } = string.Empty;
}

public sealed class ActivateResponseData
{
    [JsonPropertyName("lic_id")]
    public string LicId { get; set; } = string.Empty;

    [JsonPropertyName("activation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public string ActivationId { get; set; } = string.Empty;

    [JsonPropertyName("signed_lease")]
    public string SignedLease { get; set; } = string.Empty;

    [JsonPropertyName("next_heartbeat_sec")]
    public int NextHeartbeatSec { get; set; }
}

public sealed class HeartbeatResponseData
{
    [JsonPropertyName("lic_id")]
    public string LicId { get; set; } = string.Empty;

    [JsonPropertyName("activation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public string ActivationId { get; set; } = string.Empty;

    [JsonPropertyName("signed_lease")]
    public string SignedLease { get; set; } = string.Empty;

    [JsonPropertyName("revocation_seq")]
    public long RevocationSeq { get; set; }

    [JsonPropertyName("next_heartbeat_sec")]
    public int NextHeartbeatSec { get; set; }
}

public sealed class MachineRequest
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = "1.0";

    [JsonPropertyName("product_code")]
    public string ProductCode { get; set; } = string.Empty;

    [JsonPropertyName("app_version")]
    public string AppVersion { get; set; } = string.Empty;

    [JsonPropertyName("sdk_version")]
    public string SDKVersion { get; set; } = string.Empty;

    [JsonPropertyName("hostname")]
    public string Hostname { get; set; } = string.Empty;

    [JsonPropertyName("os_info")]
    public string OSInfo { get; set; } = string.Empty;

    [JsonPropertyName("env")]
    public string Env { get; set; } = "PHYSICAL";

    [JsonPropertyName("fp_algorithm")]
    public string FPAlgorithm { get; set; } = "V2_WEIGHTED";

    [JsonPropertyName("fp_factors")]
    public FingerprintFactors FPFactors { get; set; } = new();

    [JsonPropertyName("generated_at")]
    public long GeneratedAt { get; set; }
}

public sealed class DeactivationReceipt
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = "1.0";

    [JsonPropertyName("lic_id")]
    public string LicId { get; set; } = string.Empty;

    [JsonPropertyName("activation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public string ActivationId { get; set; } = string.Empty;

    [JsonPropertyName("product_code")]
    public string ProductCode { get; set; } = string.Empty;

    [JsonPropertyName("env")]
    public string Env { get; set; } = "PHYSICAL";

    [JsonPropertyName("fp_factors")]
    public FingerprintFactors FPFactors { get; set; } = new();

    [JsonPropertyName("high_water_mark")]
    public long HighWaterMark { get; set; }

    [JsonPropertyName("deactivated_at")]
    public long DeactivatedAt { get; set; }

    [JsonPropertyName("receipt_digest")]
    public string ReceiptDigest { get; set; } = string.Empty;
}

public sealed class LicenseStatus
{
    public bool IsValid { get; init; }
    public bool InGracePeriod { get; init; }
    public string LicId { get; init; } = string.Empty;
    public string ActivationId { get; init; } = string.Empty;
    public string Edition { get; init; } = string.Empty;
    public string Mode { get; init; } = string.Empty;
    public int Revision { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    public DateTimeOffset? LeaseExpiresAt { get; init; }
    public DateTimeOffset? MaintenanceUntil { get; init; }
    public IReadOnlyDictionary<string, bool> Features { get; init; } = new Dictionary<string, bool>();
    public IReadOnlyDictionary<string, long> Quotas { get; init; } = new Dictionary<string, long>();
    public string CustomerName { get; init; } = string.Empty;
}
