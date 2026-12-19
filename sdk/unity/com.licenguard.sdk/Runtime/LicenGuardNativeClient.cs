using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using LicenGuard.Unity.Json;
using LicenGuard.Unity.Native;
using LicenGuard.Unity.Platform;
using LicenGuard.Unity.Transport;

namespace LicenGuard.Unity
{
    /// <summary>
    /// High-level Unity / .NET Standard 2.1 client backed by the Rust native verification core (`licenguard_core`).
    /// All cryptographic verification, canonical JSON, HWM anti-rollback, tombstone checks,
    /// hardware fingerprinting, and AES-256-GCM asset unsealing execute inside native code.
    /// </summary>
    public sealed class LicenGuardNativeClient : IDisposable
    {
        private readonly NativeClientHandle _handle;
        private readonly ILicenGuardHttpTransport _transport;
        private readonly bool _ownsTransport;
        private readonly string _serverBaseUrl;
        private bool _disposed;

        public LicenGuardNativeClient(UnitySdkConfig config, ILicenGuardHttpTransport transport = null)
        {
            if (config == null)
            {
                throw new ArgumentNullException(nameof(config));
            }
            if (string.IsNullOrWhiteSpace(config.ProductCode))
            {
                throw new LicenseException(NativeErrorCodes.InvalidArgument, "ProductCode is required");
            }

            _serverBaseUrl = (config.ServerUrl ?? "http://localhost:8080").TrimEnd('/') + "/";
            if (transport != null)
            {
                _transport = transport;
                _ownsTransport = false;
            }
            else
            {
#if UNITY_2020_1_OR_NEWER
                _transport = new UnityWebRequestTransport();
                _ownsTransport = false;
#else
                _transport = new SystemHttpTransport();
                _ownsTransport = true;
#endif
            }

            string storageDir = string.IsNullOrWhiteSpace(config.StorageDirectory)
                ? UnityStoragePaths.GetDefaultStorageDirectory()
                : config.StorageDirectory;
            PlatformHints hints = config.PlatformHints ?? AndroidDeviceBridge.CollectPlatformHints();
            string configJson = SimpleJson.Serialize(config.ToNativeJsonObject(storageDir, hints));

            IntPtr errPtr;
            IntPtr rawHandle = NativeMethods.lg_client_create(NativeMethods.ToUtf8NullTerminated(configJson), out errPtr);
            if (rawHandle == IntPtr.Zero)
            {
                string errJson = NativeMethods.PtrToUtf8StringAndFree(errPtr);
                if (!string.IsNullOrEmpty(errJson))
                {
                    var errObj = SimpleJson.ParseObject(errJson);
                    throw new LicenseException(
                        SimpleJson.GetString(errObj, "code", NativeErrorCodes.InternalError),
                        SimpleJson.GetString(errObj, "message", "Failed to initialize native client"));
                }
                throw new LicenseException(NativeErrorCodes.InternalError, "Failed to initialize native client");
            }
            _handle = new NativeClientHandle(rawHandle);
        }

        public static string GetNativeVersion()
        {
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_version());
            return data as string ?? string.Empty;
        }

        public static string ComputeFactorHash(string productCode, string factorName, string rawValue)
        {
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_compute_factor_hash(
                NativeMethods.ToUtf8NullTerminated(productCode),
                NativeMethods.ToUtf8NullTerminated(factorName),
                NativeMethods.ToUtf8NullTerminated(rawValue)));
            return data as string ?? string.Empty;
        }

        public static Dictionary<string, object> VerifyTokenStandalone(
            IReadOnlyDictionary<string, string> keyring,
            string rawOrPemToken)
        {
            string krJson = SerializeKeyring(keyring);
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_verify_token_standalone(
                NativeMethods.ToUtf8NullTerminated(krJson),
                NativeMethods.ToUtf8NullTerminated(rawOrPemToken)));
            return data as Dictionary<string, object>;
        }

        public static void VerifyResponseEnvelopeStandalone(
            IReadOnlyDictionary<string, string> keyring,
            string envelopeJson,
            string expectedNonce)
        {
            string krJson = SerializeKeyring(keyring);
            NativeMethods.UnwrapResult(NativeMethods.lg_verify_response_envelope_standalone(
                NativeMethods.ToUtf8NullTerminated(krJson),
                NativeMethods.ToUtf8NullTerminated(envelopeJson),
                NativeMethods.ToUtf8NullTerminated(expectedNonce)));
        }

        public bool TryLoadCachedLicense(out LicenseStatus status)
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_try_load_cached_license(_handle));
            if (data is Dictionary<string, object> obj)
            {
                status = LicenseStatus.FromJsonObject(obj);
                return status.IsValid;
            }
            status = null;
            return false;
        }

        public LicenseStatus ImportOfflineLicense(string licPemOrToken)
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_import_offline_license(
                _handle,
                NativeMethods.ToUtf8NullTerminated(licPemOrToken)));
            return LicenseStatus.FromJsonObject(data as Dictionary<string, object>);
        }

        public LicenseStatus ValidateAndLoadToken(string rawOrPemToken, string expectedNonce = null, long? serverNowUnix = null)
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_validate_and_load_token(
                _handle,
                NativeMethods.ToUtf8NullTerminated(rawOrPemToken),
                expectedNonce == null ? null : NativeMethods.ToUtf8NullTerminated(expectedNonce),
                serverNowUnix.HasValue ? 1 : 0,
                serverNowUnix ?? 0));
            return LicenseStatus.FromJsonObject(data as Dictionary<string, object>);
        }

        public string ExportMachineRequestJson()
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_export_machine_request_json(_handle));
            return SimpleJson.Serialize(data);
        }

        public async Task<LicenseStatus> ActivateOnlineAsync(string licenseKey, CancellationToken ct = default(CancellationToken))
        {
            ThrowIfDisposed();
            object reqObj = NativeMethods.UnwrapResult(NativeMethods.lg_begin_activate_online(
                _handle,
                NativeMethods.ToUtf8NullTerminated(licenseKey)));
            string reqJson = SimpleJson.Serialize(reqObj);
            string envJson = await _transport.PostJsonAsync(_serverBaseUrl + "api/v1/client/activate", reqJson, ct).ConfigureAwait(false);
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_complete_activate_online(
                _handle,
                NativeMethods.ToUtf8NullTerminated(envJson)));
            return LicenseStatus.FromJsonObject(data as Dictionary<string, object>);
        }

        public async Task<LicenseStatus> HeartbeatAsync(CancellationToken ct = default(CancellationToken))
        {
            ThrowIfDisposed();
            object reqObj = NativeMethods.UnwrapResult(NativeMethods.lg_begin_heartbeat(_handle));
            string reqJson = SimpleJson.Serialize(reqObj);
            try
            {
                string envJson = await _transport.PostJsonAsync(_serverBaseUrl + "api/v1/client/heartbeat", reqJson, ct).ConfigureAwait(false);
                object data = NativeMethods.UnwrapResult(NativeMethods.lg_complete_heartbeat(
                    _handle,
                    NativeMethods.ToUtf8NullTerminated(envJson)));
                return LicenseStatus.FromJsonObject(data as Dictionary<string, object>);
            }
            catch (HttpRequestException)
            {
                object fallback = NativeMethods.UnwrapResult(NativeMethods.lg_heartbeat_offline_fallback(_handle));
                return LicenseStatus.FromJsonObject(fallback as Dictionary<string, object>);
            }
        }

        public async Task DeactivateOnlineAsync(CancellationToken ct = default(CancellationToken))
        {
            ThrowIfDisposed();
            object reqObj = NativeMethods.UnwrapResult(NativeMethods.lg_begin_deactivate_online(_handle));
            string reqJson = SimpleJson.Serialize(reqObj);
            string envJson = await _transport.PostJsonAsync(_serverBaseUrl + "api/v1/client/deactivate", reqJson, ct).ConfigureAwait(false);
            NativeMethods.UnwrapResult(NativeMethods.lg_complete_deactivate_online(
                _handle,
                NativeMethods.ToUtf8NullTerminated(envJson)));
        }

        public string DeactivateOfflineJson()
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_deactivate_offline_json(_handle));
            return SimpleJson.Serialize(data);
        }

        public DeactivationReceipt DeactivateOffline()
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_deactivate_offline_json(_handle));
            return DeactivationReceipt.FromJsonObject(data as Dictionary<string, object>);
        }

        public LicenseStatus GetStatus()
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_get_status(_handle));
            return LicenseStatus.FromJsonObject(data as Dictionary<string, object>);
        }

        public bool HasFeature(string featureKey)
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_has_feature(
                _handle,
                NativeMethods.ToUtf8NullTerminated(featureKey)));
            return data is bool b && b;
        }

        public bool TryGetQuota(string quotaKey, out long value)
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_try_get_quota(
                _handle,
                NativeMethods.ToUtf8NullTerminated(quotaKey)));
            if (data is Dictionary<string, object> obj && SimpleJson.GetBool(obj, "found", false))
            {
                value = SimpleJson.GetInt64(obj, "value", 0);
                return true;
            }
            value = 0;
            return false;
        }

        public void CheckQuota(string quotaKey, long currentUsage)
        {
            ThrowIfDisposed();
            NativeMethods.UnwrapResult(NativeMethods.lg_check_quota(
                _handle,
                NativeMethods.ToUtf8NullTerminated(quotaKey),
                currentUsage));
        }

        /// <summary>
        /// Anti-patch primitive: derives a 32-byte key inside Rust ONLY when the license is currently valid
        /// and <paramref name="featureKey"/> is enabled.
        /// </summary>
        public byte[] DeriveFeatureKey(string featureKey, string context)
        {
            ThrowIfDisposed();
            object data = NativeMethods.UnwrapResult(NativeMethods.lg_derive_feature_key(
                _handle,
                NativeMethods.ToUtf8NullTerminated(featureKey ?? string.Empty),
                NativeMethods.ToUtf8NullTerminated(context ?? string.Empty)));
            string b64 = data as string;
            if (string.IsNullOrEmpty(b64))
            {
                throw new LicenseException(NativeErrorCodes.InternalError, "Empty derived key returned");
            }
            return Convert.FromBase64String(b64);
        }

        /// <summary>
        /// Anti-patch primitive: decrypts an LGS1 AES-256-GCM sealed asset/config blob inside Rust ONLY
        /// when the active license is valid and <paramref name="featureKey"/> is enabled.
        /// </summary>
        public byte[] UnsealProtectedData(string featureKey, string context, byte[] sealedBlob)
        {
            ThrowIfDisposed();
            if (sealedBlob == null || sealedBlob.Length == 0)
            {
                throw new LicenseException(NativeErrorCodes.InvalidArgument, "sealedBlob is empty");
            }

            IntPtr outPtr = IntPtr.Zero;
            UIntPtr outLen = UIntPtr.Zero;
            try
            {
                NativeMethods.UnwrapResult(NativeMethods.lg_unseal_protected_blob(
                    _handle,
                    NativeMethods.ToUtf8NullTerminated(featureKey ?? string.Empty),
                    NativeMethods.ToUtf8NullTerminated(context ?? string.Empty),
                    sealedBlob,
                    (UIntPtr)sealedBlob.Length,
                    out outPtr,
                    out outLen));

                int len = checked((int)outLen.ToUInt64());
                if (len == 0 || outPtr == IntPtr.Zero)
                {
                    return Array.Empty<byte>();
                }
                byte[] plaintext = new byte[len];
                Marshal.Copy(outPtr, plaintext, 0, len);
                return plaintext;
            }
            finally
            {
                if (outPtr != IntPtr.Zero && outLen != UIntPtr.Zero)
                {
                    NativeMethods.lg_free_bytes(outPtr, outLen);
                }
            }
        }

        /// <summary>
        /// Test-only deterministic override helper. Not exported by production binaries built with --features embedded-keys-only.
        /// </summary>
        internal void SetTestOverrides(DateTimeOffset? clockOverride, FingerprintFactors fpOverride)
        {
            ThrowIfDisposed();
            string fpJson = fpOverride == null ? null : SimpleJson.Serialize(fpOverride.ToJsonObject());
            NativeMethods.UnwrapResult(NativeMethods.lg_set_test_overrides(
                _handle,
                clockOverride.HasValue ? 1 : 0,
                clockOverride.HasValue ? clockOverride.Value.ToUnixTimeSeconds() : 0,
                fpJson == null ? null : NativeMethods.ToUtf8NullTerminated(fpJson)));
        }

        private static string SerializeKeyring(IReadOnlyDictionary<string, string> keyring)
        {
            var dict = new Dictionary<string, object>();
            if (keyring != null)
            {
                foreach (var kv in keyring)
                {
                    dict[kv.Key] = kv.Value;
                }
            }
            return SimpleJson.Serialize(dict);
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(LicenGuardNativeClient));
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _handle.Dispose();
            if (_ownsTransport && _transport is IDisposable disp)
            {
                disp.Dispose();
            }
        }
    }
}
