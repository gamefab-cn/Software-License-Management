using System;

namespace LicenGuard.Unity.UI
{
    /// <summary>
    /// Maps LicenGuard native error codes to concise Simplified Chinese user-facing messages.
    /// </summary>
    public static class ActivationErrorFormatter
    {
        public static string Format(string code, string rawMessage = null)
        {
            string desc = code switch
            {
                NativeErrorCodes.LicNotFound => "未找到该授权密钥，请核对后重试。",
                NativeErrorCodes.LicExpired => "授权已到期，请更新授权码或导入新许可。",
                NativeErrorCodes.LicNotYetValid => "授权尚未到达生效时间。",
                NativeErrorCodes.LicMaintenanceExpired => "软件维护期已到期，请更新许可。",
                NativeErrorCodes.LicRevoked => "该授权已被吊销，请联系管理员。",
                NativeErrorCodes.LicSuspended => "该授权已被暂停使用。",
                NativeErrorCodes.SeatLimitExceeded => "设备激活数量已达上限。",
                NativeErrorCodes.RehostLimitExceeded => "换绑设备次数已达上限。",
                NativeErrorCodes.FingerprintMismatch => "设备硬件指纹不匹配，请重新生成机器请求并授权。",
                NativeErrorCodes.ClockRollbackDetected => "检测到系统时间异常回拨，请校准系统时间后重试。",
                NativeErrorCodes.NonceReplayOrSigInvalid => "响应签名校验失败或请求已过期，请重试。",
                NativeErrorCodes.TombstoneBlocked => "该设备上的旧授权已注销锁定，请使用新授权码。",
                NativeErrorCodes.QuotaExceeded => "已超出授权配额限制。",
                NativeErrorCodes.NotActivated => "当前设备尚未激活授权。",
                NativeErrorCodes.KeyNotFound => "未找到匹配的验签公钥。",
                NativeErrorCodes.FeatureNotEnabled => "当前授权未包含该功能模块。",
                NativeErrorCodes.DecryptionFailed => "授权数据解密失败，请检查文件完整性。",
                NativeErrorCodes.InvalidArgument => "输入参数格式不正确。",
                _ => string.IsNullOrWhiteSpace(rawMessage) ? "授权操作失败，请稍后重试。" : rawMessage
            };

            return string.IsNullOrWhiteSpace(code) ? desc : $"{code}: {desc}";
        }
    }
}
