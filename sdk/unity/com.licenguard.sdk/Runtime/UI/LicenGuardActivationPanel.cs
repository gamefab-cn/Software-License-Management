#if UNITY_2020_1_OR_NEWER
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using UnityEngine;
using UnityEngine.EventSystems;
using UnityEngine.UI;

namespace LicenGuard.Unity.UI
{
    /// <summary>
    /// Unified UGUI activation panel for LicenGuard Unity SDK.
    /// Combines online key activation, offline QR machine request / .lic import,
    /// activated license dashboard with Close button, and F1+F2 shortcut to update the key.
    /// </summary>
    public sealed class LicenGuardActivationPanel : MonoBehaviour
    {
        public static LicenGuardActivationPanel Instance { get; private set; }

        [Header("Root & Views")]
        [SerializeField] private GameObject _panelRoot;
        [SerializeField] private GameObject _unactivatedView;
        [SerializeField] private GameObject _activeView;

        [Header("Header")]
        [SerializeField] private Image _headerShieldIcon;
        [SerializeField] private Text _titleText;
        [SerializeField] private Text _statusBadgeText;
        [SerializeField] private Image _statusBadgeBackground;
        [SerializeField] private Button _closeButton;

        [Header("Online Activation")]
        [SerializeField] private InputField _licenseKeyInput;
        [SerializeField] private Button _pasteKeyButton;
        [SerializeField] private Text _productCodeText;
        [SerializeField] private Button _activateOnlineButton;
        [SerializeField] private Text _activateOnlineButtonText;
        [SerializeField] private GameObject _errorBanner;
        [SerializeField] private Text _errorBannerText;

        [Header("Offline Activation & QR")]
        [SerializeField] private RawImage _qrCodeImage;
        [SerializeField] private Text _qrPlaceholderText;
        [SerializeField] private Button _copyRequestButton;
        [SerializeField] private Button _saveRequestButton;
        [SerializeField] private InputField _offlineLicenseInput;
        [SerializeField] private Button _browseLicenseButton;
        [SerializeField] private Button _importOfflineButton;

        [Header("Active Dashboard")]
        [SerializeField] private Text _editionValueText;
        [SerializeField] private Text _customerValueText;
        [SerializeField] private Text _expiresValueText;
        [SerializeField] private Text _leaseValueText;
        [SerializeField] private Text _featuresValueText;
        [SerializeField] private Text _quotasValueText;
        [SerializeField] private Button _updateKeyButton;
        [SerializeField] private Button _syncHeartbeatButton;
        [SerializeField] private Button _deactivateOnlineButton;
        [SerializeField] private Button _offlineDeactivateButton;
        [SerializeField] private GameObject _infoNoticeBanner;
        [SerializeField] private Text _infoNoticeText;

        private LicenGuardBehaviour _behaviour;
        private Texture2D _qrTexture;
        private Font _fallbackFont;
        private bool _isBusy;
        private bool _forcingKeyUpdate;
        private string _cachedRequestJson;

        // Procedural sprites owned by this instance (destroyed on OnDestroy)
        private readonly List<Sprite> _ownedSprites = new List<Sprite>();
        private Sprite _cardSprite;
        private Sprite _subCardSprite;
        private Sprite _inputSprite;
        private Sprite _primaryBtnSprite;
        private Sprite _secondaryBtnSprite;
        private Sprite _accentOutlineBtnSprite;
        private Sprite _dangerBtnSprite;
        private Sprite _errorBannerSprite;
        private Sprite _pillAmberSprite;
        private Sprite _pillGreenSprite;
        private Sprite _pillRedSprite;
        private Sprite _pillNeutralSprite;
        private Sprite _qrFrameSprite;
        private Sprite _shieldAmberSprite;
        private Sprite _shieldGreenSprite;

        // Cached reflection handles for Unity.InputSystem (avoids hard asmdef dependency).
        private static bool _inputSystemChecked;
        private static PropertyInfo _kbCurrentProp;
        private static PropertyInfo _f1KeyProp;
        private static PropertyInfo _f2KeyProp;
        private static PropertyInfo _isPressedProp;
        private static PropertyInfo _wasPressedProp;

        private static readonly Color BgOverlay = new Color(0.045f, 0.060f, 0.090f, 0.90f);
        private static readonly Color CardBg = new Color(0.086f, 0.106f, 0.145f, 1f);
        private static readonly Color CardBorder = new Color(0.169f, 0.204f, 0.271f, 1f);
        private static readonly Color SubCardBg = new Color(0.067f, 0.086f, 0.122f, 1f);
        private static readonly Color SubCardBorder = new Color(0.145f, 0.180f, 0.243f, 1f);
        private static readonly Color InputBg = new Color(0.055f, 0.071f, 0.102f, 1f);
        private static readonly Color InputBorder = new Color(0.176f, 0.216f, 0.282f, 1f);
        private static readonly Color PrimaryBlue = new Color(0.145f, 0.388f, 0.922f, 1f);
        private static readonly Color PrimaryBlueBorder = new Color(0.255f, 0.510f, 0.980f, 1f);
        private static readonly Color SecondaryBtnBg = new Color(0.114f, 0.141f, 0.192f, 1f);
        private static readonly Color SecondaryBtnBorder = new Color(0.204f, 0.251f, 0.329f, 1f);
        private static readonly Color DangerBtnBg = new Color(0.180f, 0.086f, 0.102f, 1f);
        private static readonly Color DangerBtnBorder = new Color(0.580f, 0.165f, 0.192f, 1f);
        private static readonly Color DangerText = new Color(0.988f, 0.647f, 0.647f, 1f);
        private static readonly Color AmberText = new Color(0.961f, 0.718f, 0.298f, 1f);
        private static readonly Color GreenText = new Color(0.290f, 0.871f, 0.502f, 1f);
        private static readonly Color TextPrimary = new Color(0.933f, 0.953f, 0.976f, 1f);
        private static readonly Color TextSecondary = new Color(0.765f, 0.808f, 0.867f, 1f);
        private static readonly Color TextMuted = new Color(0.553f, 0.616f, 0.702f, 1f);
        private static readonly Color DividerColor = new Color(0.149f, 0.184f, 0.247f, 1f);

        /// <summary>
        /// Finds an existing panel or creates one dynamically on a dedicated Canvas.
        /// </summary>
        public static LicenGuardActivationPanel ShowOrCreate(LicenGuardBehaviour behaviour = null, bool openImmediately = true)
        {
            if (Instance == null)
            {
                Instance = FindObjectOfType<LicenGuardActivationPanel>(true);
            }
            if (Instance == null)
            {
                var go = new GameObject("LicenGuardActivationPanel");
                Instance = go.AddComponent<LicenGuardActivationPanel>();
            }
            if (behaviour != null)
            {
                Instance.BindBehaviour(behaviour);
            }
            if (openImmediately)
            {
                Instance.OpenPanel(forceUpdateMode: false);
            }
            return Instance;
        }

        private void Awake()
        {
            if (Instance != null && Instance != this)
            {
                Destroy(gameObject);
                return;
            }
            Instance = this;
            DontDestroyOnLoad(gameObject);

            EnsureDefaultUiIfNeeded();
            WireButtonListeners();
        }

        private void Start()
        {
            if (_behaviour == null)
            {
                BindBehaviour(LicenGuardBehaviour.Instance);
            }
            RefreshStateFromClient(autoDecideVisibility: true);
        }

        private void Update()
        {
            if (IsShortcutPressed())
            {
                HandleShortcutToggle();
            }
        }

        private void OnDestroy()
        {
            if (_behaviour != null)
            {
                _behaviour.OnLicenseUpdated.RemoveListener(HandleLicenseUpdated);
                _behaviour.OnLicenseError.RemoveListener(HandleLicenseError);
            }
            if (_qrTexture != null)
            {
                Destroy(_qrTexture);
                _qrTexture = null;
            }
            for (int i = 0; i < _ownedSprites.Count; i++)
            {
                var s = _ownedSprites[i];
                if (s != null)
                {
                    if (s.texture != null) Destroy(s.texture);
                    Destroy(s);
                }
            }
            _ownedSprites.Clear();
            if (Instance == this)
            {
                Instance = null;
            }
        }

        public void BindBehaviour(LicenGuardBehaviour behaviour)
        {
            if (_behaviour == behaviour)
            {
                return;
            }
            if (_behaviour != null)
            {
                _behaviour.OnLicenseUpdated.RemoveListener(HandleLicenseUpdated);
                _behaviour.OnLicenseError.RemoveListener(HandleLicenseError);
            }
            _behaviour = behaviour;
            if (_behaviour != null)
            {
                _behaviour.OnLicenseUpdated.AddListener(HandleLicenseUpdated);
                _behaviour.OnLicenseError.AddListener(HandleLicenseError);
                UpdateProductCodeLabel();
            }
        }

        public void OpenPanel(bool forceUpdateMode = false)
        {
            _forcingKeyUpdate = forceUpdateMode;
            if (_panelRoot != null)
            {
                _panelRoot.SetActive(true);
            }
            RefreshStateFromClient(autoDecideVisibility: false);
        }

        public void ClosePanel()
        {
            if (!CanClosePanel())
            {
                return;
            }
            _forcingKeyUpdate = false;
            ClearNotices();
            if (_panelRoot != null)
            {
                _panelRoot.SetActive(false);
            }
        }

        private bool CanClosePanel()
        {
            if (_behaviour == null || _behaviour.Client == null)
            {
                return false;
            }
            var status = _behaviour.Client.GetStatus();
            return IsStatusActive(status);
        }

        private static bool IsStatusActive(LicenseStatus status)
        {
            if (status == null || !status.IsValid)
            {
                return false;
            }
            if (status.ExpiresAt.HasValue && status.ExpiresAt.Value <= DateTimeOffset.UtcNow)
            {
                return false;
            }
            return true;
        }

        private void HandleShortcutToggle()
        {
            bool isOpen = _panelRoot != null && _panelRoot.activeSelf;
            if (!isOpen)
            {
                OpenPanel(forceUpdateMode: false);
                return;
            }

            if (CanClosePanel())
            {
                ClosePanel();
            }
        }

        private static bool IsShortcutPressed()
        {
#if ENABLE_INPUT_SYSTEM
            EnsureInputSystemReflection();
            if (_kbCurrentProp != null)
            {
                object kb = _kbCurrentProp.GetValue(null);
                if (kb != null)
                {
                    object f1 = _f1KeyProp.GetValue(kb);
                    object f2 = _f2KeyProp.GetValue(kb);
                    if (f1 != null && f2 != null)
                    {
                        bool f1Held = (bool)_isPressedProp.GetValue(f1);
                        bool f2Held = (bool)_isPressedProp.GetValue(f2);
                        bool f1Down = (bool)_wasPressedProp.GetValue(f1);
                        bool f2Down = (bool)_wasPressedProp.GetValue(f2);
                        if ((f1Held && f2Down) || (f2Held && f1Down))
                        {
                            return true;
                        }
                    }
                }
            }
#endif
#if ENABLE_LEGACY_INPUT_MANAGER || !ENABLE_INPUT_SYSTEM
            return (Input.GetKey(KeyCode.F1) && Input.GetKeyDown(KeyCode.F2))
                || (Input.GetKey(KeyCode.F2) && Input.GetKeyDown(KeyCode.F1));
#else
            return false;
#endif
        }

        private static void EnsureInputSystemReflection()
        {
            if (_inputSystemChecked)
            {
                return;
            }
            _inputSystemChecked = true;
            var kbType = Type.GetType("UnityEngine.InputSystem.Keyboard, Unity.InputSystem");
            if (kbType == null)
            {
                return;
            }
            _kbCurrentProp = kbType.GetProperty("current", BindingFlags.Public | BindingFlags.Static);
            _f1KeyProp = kbType.GetProperty("f1Key", BindingFlags.Public | BindingFlags.Instance);
            _f2KeyProp = kbType.GetProperty("f2Key", BindingFlags.Public | BindingFlags.Instance);
            if (_f1KeyProp != null)
            {
                var keyType = _f1KeyProp.PropertyType;
                _isPressedProp = keyType.GetProperty("isPressed", BindingFlags.Public | BindingFlags.Instance);
                _wasPressedProp = keyType.GetProperty("wasPressedThisFrame", BindingFlags.Public | BindingFlags.Instance);
            }
        }

        private void HandleLicenseUpdated(LicenseStatus status)
        {
            _forcingKeyUpdate = false;
            RefreshView(status, autoDecideVisibility: false);
        }

        private void HandleLicenseError(string code, string message)
        {
            string formatted = ActivationErrorFormatter.Format(code, message);
            ShowError(formatted);

            bool requiresAttention = code == NativeErrorCodes.LicExpired
                || code == NativeErrorCodes.NotActivated
                || code == NativeErrorCodes.LicRevoked
                || code == NativeErrorCodes.LicSuspended
                || code == NativeErrorCodes.FingerprintMismatch
                || code == NativeErrorCodes.ClockRollbackDetected;

            if (requiresAttention)
            {
                _forcingKeyUpdate = true;
                if (_panelRoot != null)
                {
                    _panelRoot.SetActive(true);
                }
                RefreshStateFromClient(autoDecideVisibility: false);
            }
        }

        private void UpdateProductCodeLabel()
        {
            if (_productCodeText != null)
            {
                string code = _behaviour != null && !string.IsNullOrWhiteSpace(_behaviour.ProductCode)
                    ? _behaviour.ProductCode.Trim()
                    : "未配置";
                _productCodeText.text = code;
            }
        }

        private void RefreshStateFromClient(bool autoDecideVisibility)
        {
            UpdateProductCodeLabel();

            if (_behaviour == null || _behaviour.Client == null)
            {
                RefreshView(null, autoDecideVisibility);
                if (_behaviour != null && !string.IsNullOrEmpty(_behaviour.LastInitErrorMessage))
                {
                    ShowError(ActivationErrorFormatter.Format(_behaviour.LastInitErrorCode, _behaviour.LastInitErrorMessage));
                }
                return;
            }

            LicenseStatus status = _behaviour.Client.GetStatus();
            RefreshView(status, autoDecideVisibility);
        }

        private void RefreshView(LicenseStatus status, bool autoDecideVisibility)
        {
            bool valid = IsStatusActive(status);

            if (autoDecideVisibility && _panelRoot != null)
            {
                _panelRoot.SetActive(!valid);
            }

            bool showUnactivated = !valid || _forcingKeyUpdate;
            if (_unactivatedView != null)
            {
                _unactivatedView.SetActive(showUnactivated);
            }
            if (_activeView != null)
            {
                _activeView.SetActive(!showUnactivated);
            }
            if (_closeButton != null)
            {
                _closeButton.gameObject.SetActive(valid);
            }

            if (showUnactivated)
            {
                bool expired = status != null && status.ExpiresAt.HasValue && status.ExpiresAt.Value <= DateTimeOffset.UtcNow;
                if (_headerShieldIcon != null && _shieldAmberSprite != null)
                {
                    _headerShieldIcon.sprite = _shieldAmberSprite;
                }
                if (_titleText != null)
                {
                    _titleText.text = valid ? "更新授权码" : "LicenGuard 授权激活";
                }
                if (_statusBadgeText != null)
                {
                    _statusBadgeText.text = expired ? "● 已到期" : (valid ? "● 更换授权" : "● 未激活");
                    _statusBadgeText.color = expired ? DangerText : AmberText;
                }
                if (_statusBadgeBackground != null)
                {
                    _statusBadgeBackground.sprite = expired ? _pillRedSprite : _pillAmberSprite;
                }
                if (_activateOnlineButtonText != null)
                {
                    _activateOnlineButtonText.text = valid || expired ? "更新并激活" : "立即在线激活";
                }
                RefreshMachineRequestQr();
            }
            else if (status != null)
            {
                if (_headerShieldIcon != null && _shieldGreenSprite != null)
                {
                    _headerShieldIcon.sprite = _shieldGreenSprite;
                }
                if (_titleText != null)
                {
                    _titleText.text = "授权已激活";
                }
                if (_statusBadgeText != null)
                {
                    if (status.InGracePeriod)
                    {
                        _statusBadgeText.text = "● 宽限期";
                        _statusBadgeText.color = AmberText;
                    }
                    else
                    {
                        bool isOffline = string.Equals(status.Mode, "OFFLINE", StringComparison.OrdinalIgnoreCase);
                        _statusBadgeText.text = isOffline ? "● 有效 · 离线模式" : "● 有效 · 在线模式";
                        _statusBadgeText.color = GreenText;
                    }
                }
                if (_statusBadgeBackground != null)
                {
                    _statusBadgeBackground.sprite = status.InGracePeriod ? _pillAmberSprite : _pillGreenSprite;
                }

                if (_editionValueText != null)
                {
                    _editionValueText.text = string.IsNullOrEmpty(status.Edition) ? "-" : status.Edition;
                }
                if (_customerValueText != null)
                {
                    _customerValueText.text = string.IsNullOrEmpty(status.CustomerName) ? "-" : status.CustomerName;
                }
                if (_expiresValueText != null)
                {
                    _expiresValueText.text = status.ExpiresAt.HasValue
                        ? status.ExpiresAt.Value.ToLocalTime().ToString("yyyy-MM-dd")
                        : "永久";
                }
                if (_leaseValueText != null)
                {
                    if (status.LeaseExpiresAt.HasValue)
                    {
                        TimeSpan remain = status.LeaseExpiresAt.Value - DateTimeOffset.UtcNow;
                        _leaseValueText.text = remain.TotalHours >= 1
                            ? $"剩余 {Mathf.FloorToInt((float)remain.TotalHours)} 小时"
                            : (remain.TotalMinutes > 0 ? $"剩余 {Mathf.CeilToInt((float)remain.TotalMinutes)} 分钟" : "已到期");
                    }
                    else
                    {
                        _leaseValueText.text = "离线持久";
                    }
                }
                if (_featuresValueText != null)
                {
                    _featuresValueText.text = "功能模块:  " + FormatFeatures(status.Features);
                }
                if (_quotasValueText != null)
                {
                    _quotasValueText.text = "配额:  " + FormatQuotas(status.Quotas);
                }
            }
        }

        private void RefreshMachineRequestQr()
        {
            if (_qrCodeImage == null)
            {
                return;
            }
            if (_behaviour == null || _behaviour.Client == null)
            {
                _qrCodeImage.enabled = false;
                if (_qrPlaceholderText != null)
                {
                    _qrPlaceholderText.gameObject.SetActive(true);
                    _qrPlaceholderText.text = "请先配置\nProductCode";
                }
                return;
            }

            try
            {
                _cachedRequestJson = _behaviour.Client.ExportMachineRequestJson();
                bool[,] matrix = QrCodeEncoder.Encode(_cachedRequestJson);
                RenderQrMatrixToRawImage(matrix);
                _qrCodeImage.enabled = true;
                if (_qrPlaceholderText != null)
                {
                    _qrPlaceholderText.gameObject.SetActive(false);
                }
            }
            catch (Exception ex)
            {
                _qrCodeImage.enabled = false;
                if (_qrPlaceholderText != null)
                {
                    _qrPlaceholderText.gameObject.SetActive(true);
                    _qrPlaceholderText.text = "二维码\n生成失败";
                }
                ShowError("生成机器请求二维码失败: " + ex.Message);
            }
        }

        private void RenderQrMatrixToRawImage(bool[,] matrix)
        {
            int modules = matrix.GetLength(0);
            int quietZone = 2;
            int texSize = modules + quietZone * 2;

            if (_qrTexture == null || _qrTexture.width != texSize || _qrTexture.height != texSize)
            {
                if (_qrTexture != null)
                {
                    Destroy(_qrTexture);
                }
                _qrTexture = new Texture2D(texSize, texSize, TextureFormat.RGBA32, false)
                {
                    filterMode = FilterMode.Point,
                    wrapMode = TextureWrapMode.Clamp
                };
            }

            Color32[] pixels = new Color32[texSize * texSize];
            Color32 white = new Color32(255, 255, 255, 255);
            Color32 black = new Color32(15, 20, 28, 255);

            for (int i = 0; i < pixels.Length; i++)
            {
                pixels[i] = white;
            }

            for (int y = 0; y < modules; y++)
            {
                for (int x = 0; x < modules; x++)
                {
                    if (matrix[y, x])
                    {
                        int texY = (modules - 1 - y) + quietZone;
                        int texX = x + quietZone;
                        pixels[texY * texSize + texX] = black;
                    }
                }
            }

            _qrTexture.SetPixels32(pixels);
            _qrTexture.Apply(false);
            _qrCodeImage.texture = _qrTexture;
        }

        private async void OnActivateOnlineClicked()
        {
            if (_isBusy || _behaviour == null || _behaviour.Client == null)
            {
                ShowError("SDK 尚未初始化，请检查 LicenGuardBehaviour 的 ProductCode 配置。");
                return;
            }
            string key = _licenseKeyInput != null ? _licenseKeyInput.text.Trim() : string.Empty;
            if (string.IsNullOrEmpty(key))
            {
                ShowError("请输入有效的授权密钥。");
                return;
            }

            SetBusy(true);
            ClearNotices();
            try
            {
                var status = await _behaviour.Client.ActivateOnlineAsync(key);
                _forcingKeyUpdate = false;
                _behaviour.OnLicenseUpdated?.Invoke(status);
                RefreshView(status, autoDecideVisibility: false);
                ShowInfo("在线激活成功！");
            }
            catch (LicenseException ex)
            {
                ShowError(ActivationErrorFormatter.Format(ex.Code, ex.Message));
            }
            catch (Exception ex)
            {
                ShowError("在线激活失败: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void OnImportOfflineClicked()
        {
            if (_isBusy || _behaviour == null || _behaviour.Client == null)
            {
                ShowError("SDK 尚未初始化，请检查 LicenGuardBehaviour 的 ProductCode 配置。");
                return;
            }
            string content = _offlineLicenseInput != null ? _offlineLicenseInput.text.Trim() : string.Empty;
            if (string.IsNullOrEmpty(content))
            {
                ShowError("请先粘贴离线授权内容或导入 .lic 文件。");
                return;
            }

            SetBusy(true);
            ClearNotices();
            try
            {
                var status = _behaviour.Client.ImportOfflineLicense(content);
                _forcingKeyUpdate = false;
                _behaviour.OnLicenseUpdated?.Invoke(status);
                RefreshView(status, autoDecideVisibility: false);
                ShowInfo("离线授权导入成功！");
            }
            catch (LicenseException ex)
            {
                ShowError(ActivationErrorFormatter.Format(ex.Code, ex.Message));
            }
            catch (Exception ex)
            {
                ShowError("离线授权导入失败: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void OnSyncHeartbeatClicked()
        {
            if (_isBusy || _behaviour == null || _behaviour.Client == null)
            {
                return;
            }
            SetBusy(true);
            ClearNotices();
            try
            {
                var status = await _behaviour.Client.HeartbeatAsync();
                _behaviour.OnLicenseUpdated?.Invoke(status);
                RefreshView(status, autoDecideVisibility: false);
                ShowInfo(status.InGracePeriod ? "无法连接服务器，已进入离线宽限期。" : "心跳同步成功。");
            }
            catch (LicenseException ex)
            {
                HandleLicenseError(ex.Code, ex.Message);
            }
            catch (Exception ex)
            {
                ShowError("心跳同步失败: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void OnDeactivateOnlineClicked()
        {
            if (_isBusy || _behaviour == null || _behaviour.Client == null)
            {
                return;
            }
            SetBusy(true);
            ClearNotices();
            try
            {
                await _behaviour.Client.DeactivateOnlineAsync();
                _forcingKeyUpdate = true;
                RefreshStateFromClient(autoDecideVisibility: false);
            }
            catch (LicenseException ex)
            {
                ShowError(ActivationErrorFormatter.Format(ex.Code, ex.Message));
            }
            catch (Exception ex)
            {
                ShowError("在线注销失败: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void OnOfflineDeactivateClicked()
        {
            if (_isBusy || _behaviour == null || _behaviour.Client == null)
            {
                return;
            }
            ClearNotices();
            try
            {
                string receiptJson = _behaviour.Client.DeactivateOfflineJson();
                GUIUtility.systemCopyBuffer = receiptJson;
                _forcingKeyUpdate = true;
                RefreshStateFromClient(autoDecideVisibility: false);
                ShowInfo("已生成离线注销回执并复制到剪贴板。");
            }
            catch (LicenseException ex)
            {
                ShowError(ActivationErrorFormatter.Format(ex.Code, ex.Message));
            }
            catch (Exception ex)
            {
                ShowError("生成离线注销回执失败: " + ex.Message);
            }
        }

        private void OnCopyRequestClicked()
        {
            if (string.IsNullOrEmpty(_cachedRequestJson))
            {
                RefreshMachineRequestQr();
            }
            if (!string.IsNullOrEmpty(_cachedRequestJson))
            {
                GUIUtility.systemCopyBuffer = _cachedRequestJson;
                ClearNotices();
            }
        }

        private void OnSaveRequestClicked()
        {
            if (string.IsNullOrEmpty(_cachedRequestJson))
            {
                RefreshMachineRequestQr();
            }
            if (string.IsNullOrEmpty(_cachedRequestJson))
            {
                return;
            }

            string path;
#if UNITY_EDITOR
            path = UnityEditor.EditorUtility.SaveFilePanel(
                "保存机器请求文件",
                Application.persistentDataPath,
                "licenguard_machine_request.json",
                "json");
#else
            path = Path.Combine(Application.persistentDataPath, "licenguard_machine_request.json");
#endif
            if (!string.IsNullOrEmpty(path))
            {
                File.WriteAllText(path, _cachedRequestJson, Encoding.UTF8);
            }
        }

        private void OnBrowseLicenseClicked()
        {
            string path;
#if UNITY_EDITOR
            path = UnityEditor.EditorUtility.OpenFilePanel("选择离线授权文件", Application.persistentDataPath, "lic,pem,txt");
#else
            path = Path.Combine(Application.persistentDataPath, "license.lic");
#endif
            if (!string.IsNullOrEmpty(path) && File.Exists(path) && _offlineLicenseInput != null)
            {
                _offlineLicenseInput.text = File.ReadAllText(path, Encoding.UTF8);
                ClearNotices();
            }
            else if (!string.IsNullOrEmpty(path) && !File.Exists(path))
            {
                ShowError("未找到离线授权文件: " + path);
            }
        }

        private void OnPasteKeyClicked()
        {
            if (_licenseKeyInput != null && !string.IsNullOrEmpty(GUIUtility.systemCopyBuffer))
            {
                _licenseKeyInput.text = GUIUtility.systemCopyBuffer.Trim();
            }
        }

        private void OnSwitchToUpdateKeyClicked()
        {
            ClearNotices();
            OpenPanel(forceUpdateMode: true);
        }

        private void SetBusy(bool busy)
        {
            _isBusy = busy;
            if (_activateOnlineButton != null) _activateOnlineButton.interactable = !busy;
            if (_importOfflineButton != null) _importOfflineButton.interactable = !busy;
            if (_syncHeartbeatButton != null) _syncHeartbeatButton.interactable = !busy;
            if (_deactivateOnlineButton != null) _deactivateOnlineButton.interactable = !busy;
        }

        private void ShowError(string message)
        {
            if (_errorBanner == null || _errorBannerText == null)
            {
                return;
            }
            bool hasMsg = !string.IsNullOrWhiteSpace(message);
            _errorBanner.SetActive(hasMsg);
            _errorBannerText.text = hasMsg ? "⚠  " + message : string.Empty;
        }

        private void ShowInfo(string message)
        {
            if (_infoNoticeBanner == null || _infoNoticeText == null)
            {
                return;
            }
            bool hasMsg = !string.IsNullOrWhiteSpace(message);
            _infoNoticeBanner.SetActive(hasMsg);
            _infoNoticeText.text = message ?? string.Empty;
        }

        private void ClearNotices()
        {
            ShowError(string.Empty);
            ShowInfo(string.Empty);
        }

        private static string FormatFeatures(IReadOnlyDictionary<string, bool> features)
        {
            if (features == null || features.Count == 0)
            {
                return "无";
            }
            var sb = new StringBuilder();
            foreach (var kv in features)
            {
                if (!kv.Value) continue;
                if (sb.Length > 0) sb.Append("   ·   ");
                sb.Append(kv.Key).Append(" ✓");
            }
            return sb.Length > 0 ? sb.ToString() : "无";
        }

        private static string FormatQuotas(IReadOnlyDictionary<string, long> quotas)
        {
            if (quotas == null || quotas.Count == 0)
            {
                return "默认";
            }
            var sb = new StringBuilder();
            foreach (var kv in quotas)
            {
                if (sb.Length > 0) sb.Append("   ·   ");
                sb.Append(kv.Key).Append(" ").Append(kv.Value);
            }
            return sb.ToString();
        }

        private void WireButtonListeners()
        {
            if (_closeButton != null) _closeButton.onClick.AddListener(ClosePanel);
            if (_pasteKeyButton != null) _pasteKeyButton.onClick.AddListener(OnPasteKeyClicked);
            if (_activateOnlineButton != null) _activateOnlineButton.onClick.AddListener(OnActivateOnlineClicked);
            if (_copyRequestButton != null) _copyRequestButton.onClick.AddListener(OnCopyRequestClicked);
            if (_saveRequestButton != null) _saveRequestButton.onClick.AddListener(OnSaveRequestClicked);
            if (_browseLicenseButton != null) _browseLicenseButton.onClick.AddListener(OnBrowseLicenseClicked);
            if (_importOfflineButton != null) _importOfflineButton.onClick.AddListener(OnImportOfflineClicked);
            if (_updateKeyButton != null) _updateKeyButton.onClick.AddListener(OnSwitchToUpdateKeyClicked);
            if (_syncHeartbeatButton != null) _syncHeartbeatButton.onClick.AddListener(OnSyncHeartbeatClicked);
            if (_deactivateOnlineButton != null) _deactivateOnlineButton.onClick.AddListener(OnDeactivateOnlineClicked);
            if (_offlineDeactivateButton != null) _offlineDeactivateButton.onClick.AddListener(OnOfflineDeactivateClicked);
        }

        private Sprite RegisterSprite(Sprite s)
        {
            if (s != null) _ownedSprites.Add(s);
            return s;
        }

        private void InitProceduralSprites()
        {
            _cardSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 14f, CardBg, CardBorder, 1.5f));
            _subCardSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 10f, SubCardBg, SubCardBorder, 1.2f));
            _inputSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 8f, InputBg, InputBorder, 1.2f));
            _primaryBtnSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 8f, PrimaryBlue, PrimaryBlueBorder, 1.2f));
            _secondaryBtnSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 7f, SecondaryBtnBg, SecondaryBtnBorder, 1.2f));
            _accentOutlineBtnSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 7f, new Color(0.11f, 0.17f, 0.28f, 1f), PrimaryBlueBorder, 1.2f));
            _dangerBtnSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 7f, DangerBtnBg, DangerBtnBorder, 1.2f));
            _errorBannerSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 8f, new Color(0.20f, 0.09f, 0.11f, 1f), new Color(0.55f, 0.18f, 0.21f, 1f), 1.2f));
            _pillAmberSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(48, 14f, new Color(0.24f, 0.17f, 0.07f, 1f), new Color(0.56f, 0.37f, 0.11f, 1f), 1.2f));
            _pillGreenSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(48, 14f, new Color(0.08f, 0.22f, 0.15f, 1f), new Color(0.16f, 0.50f, 0.31f, 1f), 1.2f));
            _pillRedSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(48, 14f, new Color(0.24f, 0.09f, 0.11f, 1f), new Color(0.60f, 0.18f, 0.21f, 1f), 1.2f));
            _pillNeutralSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(48, 8f, new Color(0.12f, 0.15f, 0.21f, 1f), new Color(0.20f, 0.25f, 0.33f, 1f), 1f));
            _qrFrameSprite = RegisterSprite(ProceduralUiSprites.CreateRoundedRect(64, 10f, Color.white, new Color(0.85f, 0.88f, 0.92f, 1f), 1f));
            _shieldAmberSprite = RegisterSprite(ProceduralUiSprites.CreateShieldIcon(64, AmberText, new Color(0.24f, 0.17f, 0.07f, 1f)));
            _shieldGreenSprite = RegisterSprite(ProceduralUiSprites.CreateShieldIcon(64, GreenText, new Color(0.08f, 0.22f, 0.15f, 1f)));
        }

        private void EnsureDefaultUiIfNeeded()
        {
            if (_panelRoot != null)
            {
                return;
            }

            InitProceduralSprites();

            if (EventSystem.current == null)
            {
                var esGo = new GameObject("EventSystem");
                esGo.AddComponent<EventSystem>();
                var inputSysModule = Type.GetType("UnityEngine.InputSystem.UI.InputSystemUIInputModule, Unity.InputSystem");
                if (inputSysModule != null)
                {
                    esGo.AddComponent(inputSysModule);
                }
                else
                {
                    esGo.AddComponent<StandaloneInputModule>();
                }
                DontDestroyOnLoad(esGo);
            }

            _fallbackFont = Resources.GetBuiltinResource<Font>("LegacyRuntime.ttf");
            if (_fallbackFont == null)
            {
                _fallbackFont = Resources.GetBuiltinResource<Font>("Arial.ttf");
            }

            var canvas = gameObject.AddComponent<Canvas>();
            canvas.renderMode = RenderMode.ScreenSpaceOverlay;
            canvas.sortingOrder = 9999;

            var scaler = gameObject.AddComponent<CanvasScaler>();
            scaler.uiScaleMode = CanvasScaler.ScaleMode.ScaleWithScreenSize;
            scaler.referenceResolution = new Vector2(1920f, 1080f);
            scaler.matchWidthOrHeight = 0.5f;

            gameObject.AddComponent<GraphicRaycaster>();

            _panelRoot = CreateRect("PanelRoot", transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            _panelRoot.AddComponent<Image>().color = BgOverlay;

            var card = CreateRect("Card", _panelRoot.transform, new Vector2(0.5f, 0.5f), new Vector2(0.5f, 0.5f), Vector2.zero, new Vector2(680f, 0f));
            ApplySlicedSprite(card.AddComponent<Image>(), _cardSprite);
            var cardFitter = card.AddComponent<ContentSizeFitter>();
            cardFitter.horizontalFit = ContentSizeFitter.FitMode.Unconstrained;
            cardFitter.verticalFit = ContentSizeFitter.FitMode.PreferredSize;

            var cardLayout = card.AddComponent<VerticalLayoutGroup>();
            cardLayout.padding = new RectOffset(28, 28, 20, 24);
            cardLayout.spacing = 14f;
            cardLayout.childControlWidth = true;
            cardLayout.childControlHeight = true;
            cardLayout.childForceExpandWidth = true;
            cardLayout.childForceExpandHeight = false;

            BuildTopBar(card.transform);
            BuildHeader(card.transform);
            BuildUnactivatedView(card.transform);
            BuildActiveView(card.transform);
        }

        private void BuildTopBar(Transform parent)
        {
            var topRow = CreateHorizontalRow("TopBar", parent, 24f, 8f, TextAnchor.MiddleLeft);
            var brandText = CreateText("Brand", topRow.transform, "LicenGuard SDK  —  Unity 授权管理", 12, FontStyle.Normal, TextMuted);
            brandText.gameObject.AddComponent<LayoutElement>().flexibleWidth = 1f;

            var hintPill = CreateRect("ShortcutPill", topRow.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(114f, 22f));
            ApplySlicedSprite(hintPill.AddComponent<Image>(), _pillNeutralSprite);
            var pillLe = hintPill.AddComponent<LayoutElement>();
            pillLe.preferredWidth = 114f;
            pillLe.preferredHeight = 22f;
            var hintTxt = CreateText("ShortcutText", hintPill.transform, "F1+F2 随时呼出", 11, FontStyle.Normal, TextMuted, TextAnchor.MiddleCenter);
            Stretch(hintTxt.rectTransform);

            var line = CreateRect("TopDivider", parent, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, 1f));
            line.AddComponent<Image>().color = DividerColor;
            var lineLe = line.AddComponent<LayoutElement>();
            lineLe.minHeight = 1f;
            lineLe.preferredHeight = 1f;
        }

        private void BuildHeader(Transform parent)
        {
            var header = CreateHorizontalRow("Header", parent, 36f, 10f, TextAnchor.MiddleLeft);

            var iconGo = CreateRect("ShieldIcon", header.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(28f, 28f));
            _headerShieldIcon = iconGo.AddComponent<Image>();
            _headerShieldIcon.sprite = _shieldAmberSprite;
            _headerShieldIcon.preserveAspect = true;
            var iconLe = iconGo.AddComponent<LayoutElement>();
            iconLe.preferredWidth = 28f;
            iconLe.preferredHeight = 28f;

            _titleText = CreateText("Title", header.transform, "LicenGuard 授权激活", 20, FontStyle.Bold, TextPrimary);
            var titleLe = _titleText.gameObject.AddComponent<LayoutElement>();
            titleLe.preferredHeight = 32f;

            var badgeGo = CreateRect("Badge", header.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(118f, 26f));
            _statusBadgeBackground = badgeGo.AddComponent<Image>();
            ApplySlicedSprite(_statusBadgeBackground, _pillAmberSprite);
            var badgeLe = badgeGo.AddComponent<LayoutElement>();
            badgeLe.preferredWidth = 122f;
            badgeLe.preferredHeight = 26f;
            _statusBadgeText = CreateText("BadgeText", badgeGo.transform, "● 未激活", 12, FontStyle.Bold, AmberText, TextAnchor.MiddleCenter);
            Stretch(_statusBadgeText.rectTransform, 6f, 0f);

            var spacer = CreateRect("Spacer", header.transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            spacer.AddComponent<LayoutElement>().flexibleWidth = 1f;

            _closeButton = CreateStyledButton("CloseButton", header.transform, "× 关闭", _secondaryBtnSprite, TextSecondary, 76f, 30f, 13);
            _closeButton.gameObject.SetActive(false);
        }

        private void BuildUnactivatedView(Transform parent)
        {
            _unactivatedView = CreateRect("UnactivatedView", parent, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            var vLayout = _unactivatedView.AddComponent<VerticalLayoutGroup>();
            vLayout.spacing = 10f;
            vLayout.childControlWidth = true;
            vLayout.childControlHeight = true;
            vLayout.childForceExpandWidth = true;
            vLayout.childForceExpandHeight = false;

            var onlineSectionLabel = CreateText("OnlineLabel", _unactivatedView.transform, "在线激活", 14, FontStyle.Bold, TextPrimary);
            onlineSectionLabel.gameObject.AddComponent<LayoutElement>().preferredHeight = 20f;

            var keyCaption = CreateText("KeyCaption", _unactivatedView.transform, "授权密钥", 12, FontStyle.Normal, TextMuted);
            keyCaption.gameObject.AddComponent<LayoutElement>().preferredHeight = 16f;

            var keyRow = CreateHorizontalRow("KeyRow", _unactivatedView.transform, 42f, 8f, TextAnchor.MiddleLeft);
            _licenseKeyInput = CreateInputField("LicenseKeyInput", keyRow.transform, "LG-PRO-XXXX-XXXX-XXXX", false, 42f);
            _licenseKeyInput.GetComponent<LayoutElement>().flexibleWidth = 1f;
            _pasteKeyButton = CreateStyledButton("PasteBtn", keyRow.transform, "粘贴", _secondaryBtnSprite, TextSecondary, 68f, 42f, 13);

            var prodRow = CreateHorizontalRow("ProductRow", _unactivatedView.transform, 24f, 8f, TextAnchor.MiddleLeft);
            var prodLabel = CreateText("ProdLabel", prodRow.transform, "产品代号:", 12, FontStyle.Normal, TextMuted);
            prodLabel.gameObject.AddComponent<LayoutElement>().preferredHeight = 22f;

            var prodPill = CreateRect("ProdPill", prodRow.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(120f, 22f));
            ApplySlicedSprite(prodPill.AddComponent<Image>(), _pillNeutralSprite);
            var prodPillLe = prodPill.AddComponent<LayoutElement>();
            prodPillLe.preferredWidth = 126f;
            prodPillLe.preferredHeight = 22f;
            _productCodeText = CreateText("ProductCode", prodPill.transform, "未配置", 12, FontStyle.Bold, TextSecondary, TextAnchor.MiddleCenter);
            Stretch(_productCodeText.rectTransform, 6f, 0f);

            var prodSpacer = CreateRect("ProdSpacer", prodRow.transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            prodSpacer.AddComponent<LayoutElement>().flexibleWidth = 1f;

            _activateOnlineButton = CreateStyledButton("ActivateOnlineBtn", _unactivatedView.transform, "立即在线激活", _primaryBtnSprite, Color.white, 0f, 44f, 15);
            _activateOnlineButtonText = _activateOnlineButton.GetComponentInChildren<Text>();

            _errorBanner = CreateRect("ErrorBanner", _unactivatedView.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, 38f));
            ApplySlicedSprite(_errorBanner.AddComponent<Image>(), _errorBannerSprite);
            var errLe = _errorBanner.AddComponent<LayoutElement>();
            errLe.minHeight = 38f;
            errLe.preferredHeight = 38f;
            _errorBannerText = CreateText("ErrorText", _errorBanner.transform, string.Empty, 12, FontStyle.Normal, DangerText, TextAnchor.MiddleLeft);
            Stretch(_errorBannerText.rectTransform, 14f, 4f);
            _errorBanner.SetActive(false);

            // Clean horizontal divider with 1px lines
            var divRow = CreateHorizontalRow("DividerRow", _unactivatedView.transform, 20f, 12f, TextAnchor.MiddleCenter);
            CreateHairline(divRow.transform);
            var divTxt = CreateText("DividerText", divRow.transform, "或使用离线激活", 12, FontStyle.Normal, TextMuted, TextAnchor.MiddleCenter);
            var divTxtLe = divTxt.gameObject.AddComponent<LayoutElement>();
            divTxtLe.preferredWidth = 96f;
            divTxtLe.preferredHeight = 18f;
            CreateHairline(divRow.transform);

            var offlineTitle = CreateText("OfflineTitle", _unactivatedView.transform, "离线激活 · 扫码 / 文件导入", 14, FontStyle.Bold, TextPrimary);
            offlineTitle.gameObject.AddComponent<LayoutElement>().preferredHeight = 20f;

            // Balanced 2-column offline area (fixed height 224)
            var offlineRow = CreateRect("OfflineRow", _unactivatedView.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, 224f));
            var offlineH = offlineRow.AddComponent<HorizontalLayoutGroup>();
            offlineH.spacing = 14f;
            offlineH.childControlWidth = true;
            offlineH.childControlHeight = true;
            offlineH.childForceExpandWidth = false;
            offlineH.childForceExpandHeight = true;
            var offlineRowLe = offlineRow.AddComponent<LayoutElement>();
            offlineRowLe.minHeight = 224f;
            offlineRowLe.preferredHeight = 224f;

            // Left sub-card: QR code + Copy / Save buttons
            var qrCol = CreateRect("QrCard", offlineRow.transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            ApplySlicedSprite(qrCol.AddComponent<Image>(), _subCardSprite);
            var qrColLe = qrCol.AddComponent<LayoutElement>();
            qrColLe.preferredWidth = 236f;
            var qrLayout = qrCol.AddComponent<VerticalLayoutGroup>();
            qrLayout.padding = new RectOffset(14, 14, 12, 12);
            qrLayout.spacing = 8f;
            qrLayout.childAlignment = TextAnchor.UpperCenter;
            qrLayout.childControlWidth = true;
            qrLayout.childControlHeight = true;
            qrLayout.childForceExpandWidth = true;
            qrLayout.childForceExpandHeight = false;

            var qrCenterRow = CreateHorizontalRow("QrCenterRow", qrCol.transform, 132f, 0f, TextAnchor.MiddleCenter);
            var qrFrame = CreateRect("QrFrame", qrCenterRow.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(132f, 132f));
            ApplySlicedSprite(qrFrame.AddComponent<Image>(), _qrFrameSprite);
            var qrFrameLe = qrFrame.AddComponent<LayoutElement>();
            qrFrameLe.preferredWidth = 132f;
            qrFrameLe.preferredHeight = 132f;

            var qrImgGo = CreateRect("QrImage", qrFrame.transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            Stretch(qrImgGo.GetComponent<RectTransform>(), 8f, 8f);
            _qrCodeImage = qrImgGo.AddComponent<RawImage>();

            _qrPlaceholderText = CreateText("QrPlaceholder", qrFrame.transform, "等待初始化", 12, FontStyle.Normal, new Color(0.35f, 0.40f, 0.48f, 1f), TextAnchor.MiddleCenter);
            Stretch(_qrPlaceholderText.rectTransform, 6f, 6f);
            _qrPlaceholderText.gameObject.SetActive(false);

            var qrHint = CreateText("QrHint", qrCol.transform, "机器请求二维码（授权端扫码）", 11, FontStyle.Normal, TextMuted, TextAnchor.MiddleCenter);
            var qrHintLe = qrHint.gameObject.AddComponent<LayoutElement>();
            qrHintLe.preferredHeight = 18f;

            var qrBtnRow = CreateHorizontalRow("QrBtnRow", qrCol.transform, 30f, 8f, TextAnchor.MiddleCenter);
            _copyRequestButton = CreateStyledButton("CopyReqBtn", qrBtnRow.transform, "复制 JSON", _secondaryBtnSprite, TextSecondary, 0f, 30f, 12);
            _copyRequestButton.GetComponent<LayoutElement>().flexibleWidth = 1f;
            _saveRequestButton = CreateStyledButton("SaveReqBtn", qrBtnRow.transform, "保存 .json", _secondaryBtnSprite, TextSecondary, 0f, 30f, 12);
            _saveRequestButton.GetComponent<LayoutElement>().flexibleWidth = 1f;

            // Right sub-card: Offline .lic paste area + Browse & Import buttons
            var importCol = CreateRect("ImportCard", offlineRow.transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            ApplySlicedSprite(importCol.AddComponent<Image>(), _subCardSprite);
            importCol.AddComponent<LayoutElement>().flexibleWidth = 1f;
            var impLayout = importCol.AddComponent<VerticalLayoutGroup>();
            impLayout.padding = new RectOffset(14, 14, 12, 12);
            impLayout.spacing = 10f;
            impLayout.childControlWidth = true;
            impLayout.childControlHeight = true;
            impLayout.childForceExpandWidth = true;
            impLayout.childForceExpandHeight = false;

            _offlineLicenseInput = CreateInputField("OfflineLicenseInput", importCol.transform, "粘贴签名授权内容，或点击下方浏览 .lic 文件...", true, 114f);
            var offInLe = _offlineLicenseInput.gameObject.GetComponent<LayoutElement>();
            offInLe.preferredHeight = 114f;
            offInLe.flexibleHeight = 1f;

            var impBtnRow = CreateHorizontalRow("ImpBtnRow", importCol.transform, 36f, 8f, TextAnchor.MiddleLeft);
            _browseLicenseButton = CreateStyledButton("BrowseLicBtn", impBtnRow.transform, "浏览 .lic", _secondaryBtnSprite, TextSecondary, 96f, 36f, 13);
            _importOfflineButton = CreateStyledButton("ImportOfflineBtn", impBtnRow.transform, "验证并导入授权", _accentOutlineBtnSprite, TextPrimary, 0f, 36f, 13);
            _importOfflineButton.GetComponent<LayoutElement>().flexibleWidth = 1f;
        }

        private void BuildActiveView(Transform parent)
        {
            _activeView = CreateRect("ActiveView", parent, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            var vLayout = _activeView.AddComponent<VerticalLayoutGroup>();
            vLayout.spacing = 12f;
            vLayout.childControlWidth = true;
            vLayout.childControlHeight = true;
            vLayout.childForceExpandWidth = true;
            vLayout.childForceExpandHeight = false;

            var row1 = CreateHorizontalRow("InfoRow1", _activeView.transform, 68f, 12f, TextAnchor.MiddleLeft);
            _editionValueText = CreateInfoBox(row1.transform, "版本");
            _customerValueText = CreateInfoBox(row1.transform, "客户");

            var row2 = CreateHorizontalRow("InfoRow2", _activeView.transform, 68f, 12f, TextAnchor.MiddleLeft);
            _expiresValueText = CreateInfoBox(row2.transform, "有效期至");
            _leaseValueText = CreateInfoBox(row2.transform, "租期");

            var metaBox = CreateRect("MetaBox", _activeView.transform, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            ApplySlicedSprite(metaBox.AddComponent<Image>(), _subCardSprite);
            var metaLayout = metaBox.AddComponent<VerticalLayoutGroup>();
            metaLayout.padding = new RectOffset(14, 14, 10, 10);
            metaLayout.spacing = 6f;
            metaLayout.childControlWidth = true;
            metaLayout.childControlHeight = true;
            metaLayout.childForceExpandHeight = false;

            _featuresValueText = CreateText("Features", metaBox.transform, "功能模块:  -", 13, FontStyle.Normal, GreenText);
            _featuresValueText.gameObject.AddComponent<LayoutElement>().preferredHeight = 20f;
            _quotasValueText = CreateText("Quotas", metaBox.transform, "配额:  -", 13, FontStyle.Normal, TextSecondary);
            _quotasValueText.gameObject.AddComponent<LayoutElement>().preferredHeight = 20f;

            var actionRow = CreateHorizontalRow("ActionRow", _activeView.transform, 38f, 10f, TextAnchor.MiddleCenter);
            _updateKeyButton = CreateStyledButton("UpdateKeyBtn", actionRow.transform, "更新授权码", _accentOutlineBtnSprite, TextPrimary, 0f, 38f, 13);
            _updateKeyButton.GetComponent<LayoutElement>().flexibleWidth = 1f;
            _syncHeartbeatButton = CreateStyledButton("HeartbeatBtn", actionRow.transform, "同步心跳", _secondaryBtnSprite, TextSecondary, 0f, 38f, 13);
            _syncHeartbeatButton.GetComponent<LayoutElement>().flexibleWidth = 1f;
            _deactivateOnlineButton = CreateStyledButton("DeactivateBtn", actionRow.transform, "在线注销", _dangerBtnSprite, DangerText, 0f, 38f, 13);
            _deactivateOnlineButton.GetComponent<LayoutElement>().flexibleWidth = 1f;

            _offlineDeactivateButton = CreateStyledButton("OfflineDeactivateBtn", _activeView.transform, "生成离线注销回执", _subCardSprite, TextMuted, 0f, 32f, 12);

            _infoNoticeBanner = CreateRect("InfoNotice", _activeView.transform, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, 34f));
            ApplySlicedSprite(_infoNoticeBanner.AddComponent<Image>(), _subCardSprite);
            var infoLe = _infoNoticeBanner.AddComponent<LayoutElement>();
            infoLe.preferredHeight = 34f;
            _infoNoticeText = CreateText("InfoText", _infoNoticeBanner.transform, string.Empty, 12, FontStyle.Normal, GreenText, TextAnchor.MiddleLeft);
            Stretch(_infoNoticeText.rectTransform, 12f, 4f);
            _infoNoticeBanner.SetActive(false);

            _activeView.SetActive(false);
        }

        private Text CreateInfoBox(Transform parent, string label)
        {
            var box = CreateRect(label + "Box", parent, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            ApplySlicedSprite(box.AddComponent<Image>(), _subCardSprite);
            var le = box.AddComponent<LayoutElement>();
            le.flexibleWidth = 1f;
            le.preferredHeight = 68f;

            var layout = box.AddComponent<VerticalLayoutGroup>();
            layout.padding = new RectOffset(14, 14, 10, 10);
            layout.spacing = 4f;
            layout.childControlWidth = true;
            layout.childControlHeight = true;
            layout.childForceExpandHeight = false;

            var lbl = CreateText("Label", box.transform, label, 12, FontStyle.Normal, TextMuted);
            lbl.gameObject.AddComponent<LayoutElement>().preferredHeight = 16f;
            var val = CreateText("Value", box.transform, "-", 16, FontStyle.Bold, TextPrimary);
            val.gameObject.AddComponent<LayoutElement>().preferredHeight = 24f;
            return val;
        }

        private static void ApplySlicedSprite(Image img, Sprite sprite)
        {
            img.sprite = sprite;
            img.type = Image.Type.Sliced;
            img.color = Color.white;
        }

        private static void CreateHairline(Transform parent)
        {
            var line = CreateRect("Line", parent, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, 1f));
            line.AddComponent<Image>().color = DividerColor;
            var le = line.AddComponent<LayoutElement>();
            le.flexibleWidth = 1f;
            le.minHeight = 1f;
            le.preferredHeight = 1f;
        }

        private static GameObject CreateRect(string name, Transform parent, Vector2 min, Vector2 max, Vector2 pos, Vector2 size)
        {
            var go = new GameObject(name, typeof(RectTransform));
            go.transform.SetParent(parent, false);
            var rt = go.GetComponent<RectTransform>();
            rt.anchorMin = min;
            rt.anchorMax = max;
            rt.anchoredPosition = pos;
            rt.sizeDelta = size;
            return go;
        }

        private static void Stretch(RectTransform rt, float padX = 0f, float padY = 0f)
        {
            rt.anchorMin = Vector2.zero;
            rt.anchorMax = Vector2.one;
            rt.offsetMin = new Vector2(padX, padY);
            rt.offsetMax = new Vector2(-padX, -padY);
        }

        private static GameObject CreateHorizontalRow(string name, Transform parent, float height, float spacing, TextAnchor align)
        {
            var row = CreateRect(name, parent, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, height));
            var layout = row.AddComponent<HorizontalLayoutGroup>();
            layout.spacing = spacing;
            layout.childAlignment = align;
            layout.childControlWidth = true;
            layout.childControlHeight = true;
            layout.childForceExpandWidth = false;
            layout.childForceExpandHeight = false;
            var le = row.AddComponent<LayoutElement>();
            le.minHeight = height;
            le.preferredHeight = height;
            return row;
        }

        private Text CreateText(string name, Transform parent, string text, int fontSize, FontStyle style, Color color, TextAnchor align = TextAnchor.MiddleLeft)
        {
            var go = CreateRect(name, parent, Vector2.zero, Vector2.one, Vector2.zero, Vector2.zero);
            var txt = go.AddComponent<Text>();
            txt.font = _fallbackFont;
            txt.text = text;
            txt.fontSize = fontSize;
            txt.fontStyle = style;
            txt.color = color;
            txt.alignment = align;
            txt.horizontalOverflow = HorizontalWrapMode.Wrap;
            txt.verticalOverflow = VerticalWrapMode.Overflow;
            return txt;
        }

        private Button CreateStyledButton(string name, Transform parent, string label, Sprite bgSprite, Color textColor, float width, float height, int fontSize)
        {
            var go = CreateRect(name, parent, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(width, height));
            var img = go.AddComponent<Image>();
            ApplySlicedSprite(img, bgSprite);

            var btn = go.AddComponent<Button>();
            btn.targetGraphic = img;
            var colors = btn.colors;
            colors.normalColor = Color.white;
            colors.highlightedColor = new Color(1.12f, 1.12f, 1.12f, 1f);
            colors.pressedColor = new Color(0.85f, 0.85f, 0.85f, 1f);
            colors.disabledColor = new Color(0.6f, 0.6f, 0.6f, 0.6f);
            btn.colors = colors;

            var le = go.AddComponent<LayoutElement>();
            if (width > 0f)
            {
                le.minWidth = width;
                le.preferredWidth = width;
            }
            if (height > 0f)
            {
                le.minHeight = height;
                le.preferredHeight = height;
            }

            var txt = CreateText("Text", go.transform, label, fontSize, FontStyle.Bold, textColor, TextAnchor.MiddleCenter);
            Stretch(txt.rectTransform, 6f, 2f);
            return btn;
        }

        private InputField CreateInputField(string name, Transform parent, string placeholderText, bool multiline, float height)
        {
            var go = CreateRect(name, parent, Vector2.zero, Vector2.one, Vector2.zero, new Vector2(0, height));
            ApplySlicedSprite(go.AddComponent<Image>(), _inputSprite);

            var le = go.AddComponent<LayoutElement>();
            le.minHeight = height;
            le.preferredHeight = height;

            var input = go.AddComponent<InputField>();
            input.lineType = multiline ? InputField.LineType.MultiLineNewline : InputField.LineType.SingleLine;
            input.caretColor = TextPrimary;
            input.selectionColor = new Color(0.145f, 0.388f, 0.922f, 0.45f);

            var ph = CreateText("Placeholder", go.transform, placeholderText, 13, FontStyle.Normal, TextMuted, multiline ? TextAnchor.UpperLeft : TextAnchor.MiddleLeft);
            Stretch(ph.rectTransform, 12f, 10f);
            var txt = CreateText("Text", go.transform, string.Empty, 13, FontStyle.Normal, TextPrimary, multiline ? TextAnchor.UpperLeft : TextAnchor.MiddleLeft);
            Stretch(txt.rectTransform, 12f, 10f);

            input.textComponent = txt;
            input.placeholder = ph;
            return input;
        }
    }
}
#endif
