#if UNITY_2020_1_OR_NEWER
using System;
using System.Collections.Generic;
using LicenGuard.Unity.UI;
using UnityEngine;
using UnityEngine.Events;

namespace LicenGuard.Unity
{
    [Serializable]
    public sealed class KeyringEntry
    {
        public string Kid;
        public string PublicKey;
    }

    [Serializable]
    public sealed class LicenseStatusEvent : UnityEvent<LicenseStatus> { }

    [Serializable]
    public sealed class LicenseErrorEvent : UnityEvent<string, string> { }

    /// <summary>
    /// Drop-in Unity MonoBehaviour lifecycle wrapper for LicenGuardNativeClient.
    /// Automatically initializes the Rust native core, loads cached licenses, and sends periodic heartbeats.
    /// </summary>
    public sealed class LicenGuardBehaviour : MonoBehaviour
    {
        public static LicenGuardBehaviour Instance { get; private set; }

        [Header("LicenGuard Configuration")]
        public string ProductCode = "";
        public string ServerUrl = "https://license.example.com";
        public string AppVersion = "1.0.0";
        public float HeartbeatIntervalSeconds = 3600f;
        public bool AutoLoadCachedOnStart = true;
        public bool DontDestroyAcrossScenes = true;
        public bool StrictAntiDebug = false;
        [Tooltip("Development only: production native builds compiled with --features embedded-keys-only ignore this keyring.")]
        public List<KeyringEntry> DevPublicKeyring = new List<KeyringEntry>();

        [Header("Activation Panel")]
        public bool AutoShowActivationPanel = true;
        public LicenGuardActivationPanel ActivationPanelPrefab;

        [Header("Events")]
        public LicenseStatusEvent OnLicenseUpdated = new LicenseStatusEvent();
        public LicenseErrorEvent OnLicenseError = new LicenseErrorEvent();

        public LicenGuardNativeClient Client { get; private set; }
        public string LastInitErrorCode { get; private set; }
        public string LastInitErrorMessage { get; private set; }

        private float _heartbeatTimer;
        private bool _heartbeatInFlight;

        private void Awake()
        {
            if (Instance != null && Instance != this)
            {
                Destroy(gameObject);
                return;
            }
            Instance = this;
            if (DontDestroyAcrossScenes)
            {
                DontDestroyOnLoad(gameObject);
            }

            try
            {
                var keyring = new Dictionary<string, string>(StringComparer.Ordinal);
                for (int i = 0; i < DevPublicKeyring.Count; i++)
                {
                    var e = DevPublicKeyring[i];
                    if (e != null && !string.IsNullOrWhiteSpace(e.Kid) && !string.IsNullOrWhiteSpace(e.PublicKey))
                    {
                        keyring[e.Kid.Trim()] = e.PublicKey.Trim();
                    }
                }

                Client = new LicenGuardNativeClient(new UnitySdkConfig
                {
                    ProductCode = ProductCode,
                    ServerUrl = ServerUrl,
                    AppVersion = string.IsNullOrEmpty(AppVersion) ? Application.version : AppVersion,
                    PublicKeyring = keyring,
                    StrictAntiDebug = StrictAntiDebug
                });
            }
            catch (LicenseException ex)
            {
                LastInitErrorCode = ex.Code;
                LastInitErrorMessage = ex.Message;
                OnLicenseError?.Invoke(ex.Code, ex.Message);
            }
            catch (Exception ex)
            {
                LastInitErrorCode = NativeErrorCodes.InternalError;
                LastInitErrorMessage = ex.Message;
                OnLicenseError?.Invoke(NativeErrorCodes.InternalError, ex.Message);
            }
        }

        private void Start()
        {
            if (Client != null && AutoLoadCachedOnStart)
            {
                if (Client.TryLoadCachedLicense(out var status))
                {
                    OnLicenseUpdated?.Invoke(status);
                }
            }

            if (AutoShowActivationPanel)
            {
                EnsureActivationPanel();
            }
        }

        private void EnsureActivationPanel()
        {
            if (LicenGuardActivationPanel.Instance != null)
            {
                LicenGuardActivationPanel.Instance.BindBehaviour(this);
                return;
            }
            if (ActivationPanelPrefab != null)
            {
                var panel = Instantiate(ActivationPanelPrefab);
                panel.BindBehaviour(this);
                return;
            }
            LicenGuardActivationPanel.ShowOrCreate(this, openImmediately: false);
        }

        private void Update()
        {
            if (Client == null || _heartbeatInFlight || HeartbeatIntervalSeconds <= 0f)
            {
                return;
            }

            // Only query native status when the interval elapses (avoid a P/Invoke + JSON round-trip every frame).
            _heartbeatTimer += Time.unscaledDeltaTime;
            if (_heartbeatTimer < HeartbeatIntervalSeconds)
            {
                return;
            }
            _heartbeatTimer = 0f;

            var status = Client.GetStatus();
            if (!status.IsValid || string.Equals(status.Mode, "OFFLINE", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            SendHeartbeatNow();
        }

        public async void SendHeartbeatNow()
        {
            if (Client == null || _heartbeatInFlight)
            {
                return;
            }
            _heartbeatInFlight = true;
            try
            {
                var status = await Client.HeartbeatAsync();
                OnLicenseUpdated?.Invoke(status);
            }
            catch (LicenseException ex)
            {
                LastInitErrorCode = ex.Code;
                LastInitErrorMessage = ex.Message;
                OnLicenseError?.Invoke(ex.Code, ex.Message);
            }
            catch (Exception ex)
            {
                LastInitErrorCode = NativeErrorCodes.InternalError;
                LastInitErrorMessage = ex.Message;
                OnLicenseError?.Invoke(NativeErrorCodes.InternalError, ex.Message);
            }
            finally
            {
                _heartbeatInFlight = false;
            }
        }

        private void OnDestroy()
        {
            if (Instance == this)
            {
                Instance = null;
            }
            Client?.Dispose();
            Client = null;
        }
    }
}
#endif
