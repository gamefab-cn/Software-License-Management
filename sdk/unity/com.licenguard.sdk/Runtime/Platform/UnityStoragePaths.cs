using System;
using System.IO;

namespace LicenGuard.Unity.Platform
{
    public static class UnityStoragePaths
    {
        public static string GetDefaultStorageDirectory()
        {
#if UNITY_2020_1_OR_NEWER
            return Path.Combine(UnityEngine.Application.persistentDataPath, "licenguard");
#else
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(local))
            {
                local = Path.GetTempPath();
            }
            return Path.Combine(local, "LicenGuard");
#endif
        }
    }
}
