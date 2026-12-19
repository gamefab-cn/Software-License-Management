using System;

namespace LicenGuard.Unity.Platform
{
    /// <summary>
    /// Collects platform-provided device identity hints for the Rust native core.
    /// On Android devices, reads ANDROID_ID and Widevine DRM deviceUniqueId (when available)
    /// without requesting privileged READ_PHONE_STATE permissions.
    /// </summary>
    public static class AndroidDeviceBridge
    {
        public static PlatformHints CollectPlatformHints()
        {
            var hints = new PlatformHints();

#if UNITY_ANDROID && !UNITY_EDITOR
            try
            {
                hints.DeviceUniqueId = UnityEngine.SystemInfo.deviceUniqueIdentifier ?? string.Empty;
                hints.Hostname = UnityEngine.SystemInfo.deviceName ?? "android-device";
                hints.OsInfo = UnityEngine.SystemInfo.operatingSystem ?? "Android";
            }
            catch
            {
                // Ignore if invoked before Unity subsystem initialization
            }

            try
            {
                using (var unityPlayer = new UnityEngine.AndroidJavaClass("com.unity3d.player.UnityPlayer"))
                using (var activity = unityPlayer.GetStatic<UnityEngine.AndroidJavaObject>("currentActivity"))
                using (var resolver = activity.Call<UnityEngine.AndroidJavaObject>("getContentResolver"))
                using (var secure = new UnityEngine.AndroidJavaClass("android.provider.Settings$Secure"))
                {
                    hints.AndroidId = secure.CallStatic<string>("getString", resolver, "android_id") ?? string.Empty;
                }
            }
            catch
            {
                // Keep empty if Android context is unavailable
            }

            try
            {
                // Widevine UUID: edef8ba9-79d6-4ace-a3c8-27dcd51d21ed
                using (var uuidCls = new UnityEngine.AndroidJavaClass("java.util.UUID"))
                using (var widevineUuid = new UnityEngine.AndroidJavaObject("java.util.UUID", unchecked((long)0xEDEF8BA979D64ACEUL), unchecked((long)0xA3C827DCD51D21EDUL)))
                using (var drm = new UnityEngine.AndroidJavaObject("android.media.MediaDrm", widevineUuid))
                {
                    try
                    {
                        byte[] idBytes = drm.Call<byte[]>("getPropertyByteArray", "deviceUniqueId");
                        if (idBytes != null && idBytes.Length > 0)
                        {
                            hints.WidevineId = Convert.ToBase64String(idBytes);
                        }
                    }
                    finally
                    {
                        try { drm.Call("close"); } catch { try { drm.Call("release"); } catch { } }
                    }
                }
            }
            catch
            {
                // Widevine DRM may be unavailable on emulators or stripped firmware
            }
#elif UNITY_2020_1_OR_NEWER
            try
            {
                hints.Hostname = Environment.MachineName ?? string.Empty;
                hints.OsInfo = UnityEngine.SystemInfo.operatingSystem ?? string.Empty;
                hints.DeviceUniqueId = UnityEngine.SystemInfo.deviceUniqueIdentifier ?? string.Empty;
            }
            catch
            {
                // Ignore if invoked outside main thread
            }
#else
            hints.Hostname = Environment.MachineName ?? string.Empty;
            hints.OsInfo = Environment.OSVersion.VersionString ?? string.Empty;
#endif
            return hints;
        }
    }
}
