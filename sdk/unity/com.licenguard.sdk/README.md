# LicenGuard Native Unity SDK (`com.licenguard.sdk`)

基于 Rust 原生核心库（`licenguard_core`）+ 零依赖 C# P/Invoke 封装的 Unity 授权验签 SDK，支持 **Windows `x86_64`** 与 **Android `arm64-v8a` / `armeabi-v7a`**，兼容 **Unity 2021.3+**、`.NET Standard 2.1`、`C# 9.0` 与 **IL2CPP High 裁剪等级**。

完整平台部署、服务端配置、错误码表与 API 速查见仓库根目录 [`README.md`](../../../README.md)。

## 1. 引入 Unity 工程（三种方式）

1. **Git URL 一键安装（推荐）**
   - 打开 Unity **Package Manager** → `+` → **Add package from git URL...**
   - 输入：
     ```text
     https://github.com/gamefab-cn/Software-License-Management.git?path=sdk/unity/com.licenguard.sdk#v1.2.0
     ```
2. **Release `.tgz` 安装包**
   - 从 [GitHub Release `v1.2.0`](https://github.com/gamefab-cn/Software-License-Management/releases/tag/v1.2.0) 下载 `com.licenguard.sdk-1.2.0.tgz`。
   - 打开 Unity **Package Manager** → `+` → **Add package from tarball...** 选择该文件。
3. **本地磁盘引入**
   - 打开 Unity **Package Manager** → `+` → **Add package from disk...** 选择 `sdk/unity/com.licenguard.sdk/package.json`。

### Player Settings 推荐配置
- **Windows**：Scripting Backend = `IL2CPP`，Architecture = `x86_64`
- **Android**：Scripting Backend = `IL2CPP`，Target Architectures 勾选 `ARM64`（可选 `ARMv7`）
- Android `arm64-v8a` `.so` 已启用 `-Wl,-z,max-page-size=16384`，满足 Google Play 16KB ELF 页对齐要求。

## 2. 生产构建（内置混淆公钥，防公钥替换）

预编译二进制默认未开启 `--features embedded-keys-only`（方便联调时传入 `PublicKeyring`）。**正式商业发版请务必启用 `-EmbeddedKeysOnly` 并将公钥与业务密钥编译进 Rust 二进制**：

```powershell
# Windows x86_64
powershell -ExecutionPolicy Bypass -File sdk\core-rust\scripts\build-windows.ps1 `
  -EmbeddedKeysOnly `
  -EmbedKeysJson '{"key_prod_01":"<BASE64_OR_PEM_PUBKEY>"}' `
  -EmbedAppSecret "<YOUR_STRONG_RANDOM_SECRET>" `
  -EmbedHwmSalt "<YOUR_PRODUCT_HWM_SALT>"

# Android arm64-v8a + armeabi-v7a
powershell -ExecutionPolicy Bypass -File sdk\core-rust\scripts\build-android.ps1 `
  -EmbeddedKeysOnly `
  -EmbedKeysJson '{"key_prod_01":"<BASE64_OR_PEM_PUBKEY>"}' `
  -EmbedAppSecret "<YOUR_STRONG_RANDOM_SECRET>" `
  -EmbedHwmSalt "<YOUR_PRODUCT_HWM_SALT>"
```

## 3. 代码接入示例

### 在线激活、心跳与错误处理

可直接挂载 `LicenGuardBehaviour` 组件，或在代码中调用 `LicenGuardNativeClient`：

```csharp
using System.IO;
using LicenGuard.Unity;
using UnityEngine;

var client = new LicenGuardNativeClient(new UnitySdkConfig
{
    ProductCode = "DATAV-PRO",
    ServerUrl = "https://license.example.com",
    AppVersion = Application.version,
    StrictAntiDebug = !Debug.isDebugBuild
});

try
{
    if (!client.TryLoadCachedLicense(out var status))
    {
        status = await client.ActivateOnlineAsync("LG-DATAV-XXXX-XXXX-XXXX-XXXX");
    }
    else
    {
        status = await client.HeartbeatAsync(); // 断网自动回退至宽限期校验
    }
}
catch (LicenseException ex)
{
    Debug.LogError($"[{ex.Code}] {ex.Message}");
}
```

### 纯内网离线导入与换机

```csharp
// 1. 导出机器请求 (.req) 交管理员在后台签发 .lic
File.WriteAllText(Path.Combine(Application.persistentDataPath, "machine.req"), client.ExportMachineRequestJson());

// 2. 导入签发后的 .lic（支持原始 LG1 或 PEM）
LicenseStatus status = client.ImportOfflineLicense(File.ReadAllText(licPath));

// 3. 离线换机：写入不可逆 Tombstone 并输出 .receipt 回执提交后台核销
File.WriteAllText(Path.Combine(Application.persistentDataPath, "deactivate.receipt"), client.DeactivateOfflineJson());
```

### 反 Patch 最佳实践：使用原生密钥解封受保护资源

不要只写 `if (client.HasFeature("pro_level"))`（容易在 C# 层被改返回值绕过）。推荐使用随 Rust 核心提供的 `lg_seal` CLI 加密关键配置/模型/关卡数据：

```powershell
cd sdk\core-rust
cargo run --bin lg_seal -- `
  --product DATAV-PRO `
  --feature ai_copilot `
  --context cfg_v1 `
  --secret "<YOUR_STRONG_RANDOM_SECRET>" `
  --in level_config.json `
  --out level_config.lgs1
```

在 Unity 中由 Rust 内部**校验授权 + 运行时单调过期复查 + 功能开关校验**后直接解密返回字节：

```csharp
byte[] plainConfig = client.UnsealProtectedData("ai_copilot", "cfg_v1", sealedBytes);
```

## 4. `link.xml` 与代码裁剪

包内 `Runtime/link.xml` 已默认保留 `LicenGuard.Unity` 程序集，且内置零反射 `SimpleJson`，在 IL2CPP `High` 裁剪等级下仍可稳定运行。
