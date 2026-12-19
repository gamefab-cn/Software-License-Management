# LicenGuard Native Unity SDK (`com.licenguard.sdk`)

基于 Rust 原生核心库（`licenguard_core`）+ 零依赖 C# P/Invoke 封装的 Unity 授权验签 SDK（支持 **Windows x86_64** 与 **Android arm64-v8a / armeabi-v7a**，兼容 `.NET Standard 2.1` / `C# 9.0` / `IL2CPP` 高裁剪等级）。

## 1. 引入 Unity 工程

1. 打开 Unity **Package Manager** → `+` → **Add package from disk...**
2. 选择 `sdk/unity/com.licenguard.sdk/package.json`。
3. 商业发布推荐在 **Player Settings** 中启用 **IL2CPP**：
   - Windows：Scripting Backend = `IL2CPP`，Architecture = `x86_64`
   - Android：Scripting Backend = `IL2CPP`，Target Architectures 勾选 `ARM64`（可选 `ARMv7`）
   - Android `.so` 已启用 `-Wl,-z,max-page-size=16384`，满足 Google Play 16KB ELF 页对齐要求。

## 2. 生产构建（内置混淆公钥，防公钥替换）

开发/测试默认构建的 DLL 允许运行时传入 `PublicKeyring`。**正式发版请务必启用 `--features embedded-keys-only` 并将公钥与业务密钥编译进 Rust 二进制**：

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

### 基础授权与心跳
直接挂载 `LicenGuardBehaviour` 组件，或在代码中调用 `LicenGuardNativeClient`：

```csharp
using LicenGuard.Unity;

var client = new LicenGuardNativeClient(new UnitySdkConfig
{
    ProductCode = "DATAV-PRO",
    ServerUrl = "https://license.example.com",
    AppVersion = Application.version,
    StrictAntiDebug = true
});

if (!client.TryLoadCachedLicense(out var status))
{
    status = await client.ActivateOnlineAsync("LG-DATAV-XXXX-XXXX-XXXX-XXXX");
}
```

### 反 Patch 最佳实践：使用原生密钥解封受保护资源

不要只写 `if (client.HasFeature("pro_level"))`（容易在 C# 层被改返回值绕过）。推荐使用随 Rust 核心提供的 `lg_seal` CLI 加密关键配置/模型/关卡数据：

```powershell
cd sdk\core-rust
cargo run --bin lg_seal -- `
  --product DATAV-PRO `
  --feature ai_copilot `
  --context cfg_v1 `
  --in level_config.json `
  --out level_config.lgs1
```

在 Unity 中由 Rust 内部**校验授权 + 运行时单调过期复查 + 功能开关校验**后直接解密返回字节：

```csharp
byte[] plainConfig = client.UnsealProtectedData("ai_copilot", "cfg_v1", sealedBytes);
```

## 4. `link.xml` 与代码裁剪

包内 `Runtime/link.xml` 已默认保留 `LicenGuard.Unity` 程序集，且内置零反射 `SimpleJson`，在 IL2CPP `High` 裁剪等级下仍可稳定运行。
