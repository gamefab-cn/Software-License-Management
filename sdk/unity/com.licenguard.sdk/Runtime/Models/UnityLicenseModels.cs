using System;
using System.Collections.Generic;
using LicenGuard.Unity.Json;

namespace LicenGuard.Unity
{
    public sealed class PlatformHints
    {
        public string AndroidId { get; set; } = string.Empty;
        public string WidevineId { get; set; } = string.Empty;
        public string DeviceUniqueId { get; set; } = string.Empty;
        public string Hostname { get; set; } = string.Empty;
        public string OsInfo { get; set; } = string.Empty;

        public Dictionary<string, object> ToJsonObject()
        {
            return new Dictionary<string, object>
            {
                { "android_id", AndroidId ?? string.Empty },
                { "widevine_id", WidevineId ?? string.Empty },
                { "device_unique_id", DeviceUniqueId ?? string.Empty },
                { "hostname", Hostname ?? string.Empty },
                { "os_info", OsInfo ?? string.Empty }
            };
        }
    }

    public sealed class FingerprintFactors
    {
        public string BoardUuid { get; set; } = string.Empty;
        public string DiskSerial { get; set; } = string.Empty;
        public string CpuSig { get; set; } = string.Empty;
        public List<string> MacSet { get; set; } = new List<string>();
        public string VmUuid { get; set; }
        public string MachineId { get; set; }

        public Dictionary<string, object> ToJsonObject()
        {
            var dict = new Dictionary<string, object>
            {
                { "board_uuid", BoardUuid ?? string.Empty },
                { "disk_serial", DiskSerial ?? string.Empty },
                { "cpu_sig", CpuSig ?? string.Empty },
                { "mac_set", MacSet ?? new List<string>() }
            };
            if (!string.IsNullOrEmpty(VmUuid))
            {
                dict["vm_uuid"] = VmUuid;
            }
            if (!string.IsNullOrEmpty(MachineId))
            {
                dict["machine_id"] = MachineId;
            }
            return dict;
        }

        internal static FingerprintFactors FromJsonObject(Dictionary<string, object> obj)
        {
            var fp = new FingerprintFactors();
            if (obj == null)
            {
                return fp;
            }
            fp.BoardUuid = SimpleJson.GetString(obj, "board_uuid");
            fp.DiskSerial = SimpleJson.GetString(obj, "disk_serial");
            fp.CpuSig = SimpleJson.GetString(obj, "cpu_sig");
            fp.VmUuid = obj.TryGetValue("vm_uuid", out var vm) && vm != null ? Convert.ToString(vm) : null;
            fp.MachineId = obj.TryGetValue("machine_id", out var mid) && mid != null ? Convert.ToString(mid) : null;
            var macArr = SimpleJson.GetArray(obj, "mac_set");
            if (macArr != null)
            {
                for (int i = 0; i < macArr.Count; i++)
                {
                    if (macArr[i] != null)
                    {
                        fp.MacSet.Add(Convert.ToString(macArr[i]));
                    }
                }
            }
            return fp;
        }
    }

    public sealed class UnitySdkConfig
    {
        public string ProductCode { get; set; } = string.Empty;
        public string ServerUrl { get; set; } = "http://localhost:8080";
        public string AppVersion { get; set; } = "1.0.0";
        public string SdkVersion { get; set; } = "1.0.0-unity-rust";
        public DateTimeOffset? AppBuildTime { get; set; }
        public string EnvironmentType { get; set; } = "PHYSICAL";
        public Dictionary<string, string> PublicKeyring { get; set; } = new Dictionary<string, string>(StringComparer.Ordinal);
        public string StorageDirectory { get; set; } = string.Empty;
        public string HwmSecretSalt { get; set; }
        public int ClockSkewToleranceSeconds { get; set; } = 600;
        public PlatformHints PlatformHints { get; set; }
        public bool StrictAntiDebug { get; set; }

        internal Dictionary<string, object> ToNativeJsonObject(string resolvedStorageDir, PlatformHints resolvedHints)
        {
            var kr = new Dictionary<string, object>();
            if (PublicKeyring != null)
            {
                foreach (var kv in PublicKeyring)
                {
                    kr[kv.Key] = kv.Value;
                }
            }

            var dict = new Dictionary<string, object>
            {
                { "product_code", ProductCode ?? string.Empty },
                { "app_version", AppVersion ?? "1.0.0" },
                { "sdk_version", SdkVersion ?? "1.0.0-unity-rust" },
                { "environment_type", EnvironmentType ?? "PHYSICAL" },
                { "public_keyring", kr },
                { "storage_directory", resolvedStorageDir ?? string.Empty },
                { "clock_skew_tolerance_seconds", ClockSkewToleranceSeconds },
                { "strict_anti_debug", StrictAntiDebug }
            };

            if (AppBuildTime.HasValue)
            {
                dict["app_build_time_unix"] = AppBuildTime.Value.ToUnixTimeSeconds();
            }
            if (!string.IsNullOrEmpty(HwmSecretSalt))
            {
                dict["hwm_secret_salt"] = HwmSecretSalt;
            }
            if (resolvedHints != null)
            {
                dict["platform_hints"] = resolvedHints.ToJsonObject();
            }
            return dict;
        }
    }

    public sealed class LicenseStatus
    {
        public bool IsValid { get; internal set; }
        public bool InGracePeriod { get; internal set; }
        public string LicId { get; internal set; } = string.Empty;
        public string ActivationId { get; internal set; } = string.Empty;
        public string Edition { get; internal set; } = string.Empty;
        public string Mode { get; internal set; } = string.Empty;
        public int Revision { get; internal set; }
        public DateTimeOffset? ExpiresAt { get; internal set; }
        public DateTimeOffset? LeaseExpiresAt { get; internal set; }
        public DateTimeOffset? MaintenanceUntil { get; internal set; }
        public IReadOnlyDictionary<string, bool> Features { get; internal set; } = new Dictionary<string, bool>();
        public IReadOnlyDictionary<string, long> Quotas { get; internal set; } = new Dictionary<string, long>();
        public string CustomerName { get; internal set; } = string.Empty;

        internal static LicenseStatus FromJsonObject(Dictionary<string, object> obj)
        {
            if (obj == null)
            {
                return new LicenseStatus();
            }

            long? exp = SimpleJson.GetNullableInt64(obj, "expires_at");
            long? leaseExp = SimpleJson.GetNullableInt64(obj, "lease_expires_at");
            long? maint = SimpleJson.GetNullableInt64(obj, "maintenance_until");

            var features = new Dictionary<string, bool>(StringComparer.Ordinal);
            var fObj = SimpleJson.GetObject(obj, "features");
            if (fObj != null)
            {
                foreach (var kv in fObj)
                {
                    if (kv.Value is bool b)
                    {
                        features[kv.Key] = b;
                    }
                }
            }

            var quotas = new Dictionary<string, long>(StringComparer.Ordinal);
            var qObj = SimpleJson.GetObject(obj, "quotas");
            if (qObj != null)
            {
                foreach (var kv in qObj)
                {
                    quotas[kv.Key] = SimpleJson.GetInt64(qObj, kv.Key, 0);
                }
            }

            return new LicenseStatus
            {
                IsValid = SimpleJson.GetBool(obj, "is_valid", false),
                InGracePeriod = SimpleJson.GetBool(obj, "in_grace_period", false),
                LicId = SimpleJson.GetString(obj, "lic_id"),
                ActivationId = SimpleJson.GetString(obj, "activation_id"),
                Edition = SimpleJson.GetString(obj, "edition"),
                Mode = SimpleJson.GetString(obj, "mode"),
                Revision = SimpleJson.GetInt32(obj, "revision", 0),
                ExpiresAt = exp.HasValue ? DateTimeOffset.FromUnixTimeSeconds(exp.Value) : (DateTimeOffset?)null,
                LeaseExpiresAt = leaseExp.HasValue ? DateTimeOffset.FromUnixTimeSeconds(leaseExp.Value) : (DateTimeOffset?)null,
                MaintenanceUntil = maint.HasValue ? DateTimeOffset.FromUnixTimeSeconds(maint.Value) : (DateTimeOffset?)null,
                Features = features,
                Quotas = quotas,
                CustomerName = SimpleJson.GetString(obj, "customer_name")
            };
        }
    }

    public sealed class DeactivationReceipt
    {
        public string SchemaVersion { get; internal set; } = "1.0";
        public string LicId { get; internal set; } = string.Empty;
        public string ActivationId { get; internal set; } = string.Empty;
        public string ProductCode { get; internal set; } = string.Empty;
        public string Env { get; internal set; } = "PHYSICAL";
        public FingerprintFactors FpFactors { get; internal set; } = new FingerprintFactors();
        public long HighWaterMark { get; internal set; }
        public long DeactivatedAt { get; internal set; }
        public string ReceiptDigest { get; internal set; } = string.Empty;

        internal static DeactivationReceipt FromJsonObject(Dictionary<string, object> obj)
        {
            if (obj == null)
            {
                return new DeactivationReceipt();
            }
            return new DeactivationReceipt
            {
                SchemaVersion = SimpleJson.GetString(obj, "schema_version", "1.0"),
                LicId = SimpleJson.GetString(obj, "lic_id"),
                ActivationId = SimpleJson.GetString(obj, "activation_id"),
                ProductCode = SimpleJson.GetString(obj, "product_code"),
                Env = SimpleJson.GetString(obj, "env", "PHYSICAL"),
                FpFactors = FingerprintFactors.FromJsonObject(SimpleJson.GetObject(obj, "fp_factors")),
                HighWaterMark = SimpleJson.GetInt64(obj, "high_water_mark", 0),
                DeactivatedAt = SimpleJson.GetInt64(obj, "deactivated_at", 0),
                ReceiptDigest = SimpleJson.GetString(obj, "receipt_digest")
            };
        }
    }
}
