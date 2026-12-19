# LicenGuard 企业级软件授权管理平台

支持 **在线激活 / 心跳续期 + 断网宽限降级 + 纯内网离线证书导入** 混合模式的企业级软件授权管理与风控平台。基于 **Ed25519 非对称签名** 与 **RFC 8785 Canonical JSON**，客户端提供纯托管 **.NET 10 SDK** 与面向 **Unity（Windows + Android）** 的 **Rust 原生验签核心 + 零依赖 P/Invoke UPM 包**。

- **最新版本**：[`v1.1.1`](https://github.com/gamefab-cn/Software-License-Management/releases/tag/v1.1.1)
- **架构设计文档**：[`docs/architecture-design.md`](docs/architecture-design.md)
- **跨语言测试向量**：[`sdk/test-vectors/ed25519-v1.json`](sdk/test-vectors/ed25519-v1.json)

---

## 目录

1. [工程结构与 SDK 选型](#1-工程结构与-sdk-选型)
2. [服务端与管理后台部署](#2-服务端与管理后台部署)
3. [管理后台全生命周期操作指南](#3-管理后台全生命周期操作指南)
4. [Unity 接入指南（Rust 原生核心 + P/Invoke）](#4-unity-接入指南rust-原生核心--pinvoke)
5. [.NET 10 纯托管 C# SDK 接入指南](#5-net-10-纯托管-c-sdk-接入指南)
6. [客户端错误码与处置建议](#6-客户端错误码与处置建议)
7. [HTTP API 速查](#7-http-api-速查)
8. [开发测试与验证命令](#8-开发测试与验证命令)
9. [常见问题（FAQ）](#9-常见问题faq)

---

## 1. 工程结构与 SDK 选型

### 1.1 仓库目录结构

```text
AuthorizationManage/
├── docs/
│   └── architecture-design.md              # 总体架构与安全设计方案
├── deploy/
│   └── docker-compose.yml                  # 生产级编排（PostgreSQL 16 + Redis 7 + Server + Web）
├── server/                                 # Go + Gin 授权服务端
│   ├── cmd/api/main.go                     # HTTP API 入口
│   ├── internal/config/config.go           # 环境变量配置定义
│   ├── internal/crypto/                    # Ed25519 / AES-256-GCM 信封加密 / Canonical JSON / 指纹加权
│   ├── internal/handler/                   # /api/v1/client/* 与 /api/v1/admin/* 路由
│   ├── internal/service/                   # 激活、心跳、离线发证、换机核销、密钥轮换服务
│   ├── internal/store/                     # memory 快照模式 + PostgreSQL 16 + Redis 7 实现
│   └── migrations/001_init.sql             # PostgreSQL 初始化 DDL
├── web/                                    # React 18 + TypeScript + Ant Design 5 管理后台
└── sdk/
    ├── test-vectors/ed25519-v1.json        # Go / C# / Rust 共享跨语言测试向量
    ├── core-rust/                          # Rust 原生验签核心库 (licenguard_core) + lg_seal CLI
    │   ├── include/licenguard_core.h       # 标准 C ABI 头文件
    │   ├── scripts/build-windows.ps1       # 编译 Windows x86_64 DLL 并复制到 Unity 包
    │   ├── scripts/build-android.ps1       # 编译 Android ARM64/ARMv7 .so (16KB 页对齐)
    │   └── src/bin/lg_seal.rs              # 资源 AES-256-GCM 封包 CLI 工具
    ├── unity/
    │   ├── com.licenguard.sdk/             # 零依赖 Unity UPM 包 (.NET Standard 2.1 / C# 9.0)
    │   └── tests/                          # netstandard2.1 编译检查 + 原生 P/Invoke / Go E2E 测试
    └── csharp/                             # 纯托管 C# / .NET 10 SDK 与 Demo
```

### 1.2 客户端 SDK 选型对比

| 维度 | Unity 原生 SDK (`com.licenguard.sdk`) | .NET 10 纯托管 SDK (`LicenGuard.Sdk`) |
| :--- | :--- | :--- |
| **底层实现** | Rust 原生库 `licenguard_core` + P/Invoke | 纯托管 C# + `BouncyCastle.Cryptography` |
| **目标平台** | Unity Windows `x86_64` + Android `arm64-v8a` / `armeabi-v7a` | .NET 10 桌面应用 / 后端服务 / CLI |
| **依赖与兼容** | 零外部依赖，`.NET Standard 2.1` / `C# 9.0` / IL2CPP 高裁剪安全 | 依赖 `net10.0` 与 `BouncyCastle.Cryptography` |
| **抗改 DLL / 防逆向** | **强**（支持 XOR 分片内嵌公钥、反调试、原生 AES-256-GCM 资源解封） | 弱（纯 IL 易被 dnSpy 修改） |
| **HWM / Tombstone** | 双锚点（`.dat` + `.bak`）HMAC-SHA256 校验 | 双锚点 HWM + JSON Tombstone |
| **适用场景** | Unity 商业项目（PC / Android）或需 C ABI 集成的其他语言 | 内部工具、服务端校验、非 Unity .NET 10 客户端 |

> Unity 工程请**务必使用** `sdk/unity/com.licenguard.sdk`，不要直接导入 `sdk/csharp` 的 `net10.0` NuGet 包。

---

## 2. 服务端与管理后台部署

### 2.1 方式一：本地零依赖快速启动（开发与联调）

**1) 启动 Go 授权服务端（Windows PowerShell）**

```powershell
cd d:\AuthorizationManage\server
$env:HOST = "127.0.0.1"
$env:PORT = "8080"
$env:STORAGE_DRIVER = "memory"
$env:DATA_FILE = "d:\AuthorizationManage\server\data\snapshot.json"
go run ./cmd/api
```

**Linux / macOS（bash）**

```bash
cd server
HOST=127.0.0.1 PORT=8080 STORAGE_DRIVER=memory DATA_FILE=./data/snapshot.json go run ./cmd/api
```

验证健康检查接口：

```bash
curl http://127.0.0.1:8080/healthz
# 预期返回: {"service":"licenguard-server","status":"ok"}
```

**2) 启动 React 管理后台（需 Node.js 20+）**

```powershell
cd d:\AuthorizationManage\web
npm install
npm run dev
# 浏览器访问 http://localhost:5173
# 默认管理员账号: admin / Admin@123456
```

### 2.2 方式二：直接运行预编译服务端二进制（GitHub Release）

从 [Releases `v1.1.0`](https://github.com/gamefab-cn/Software-License-Management/releases/tag/v1.1.0) 下载对应平台文件：

- Windows x64：`licenguard-server-windows-amd64.exe`
- Linux x64：`licenguard-server-linux-amd64`

```bash
# Linux 示例（生产模式建议配合 PostgreSQL + Redis）
chmod +x licenguard-server-linux-amd64
HOST=0.0.0.0 PORT=8080 \
  STORAGE_DRIVER=memory \
  DATA_FILE=/var/lib/licenguard/snapshot.json \
  LICENGUARD_MASTER_KEY="<32字节以上强随机密钥>" \
  JWT_SECRET="<强随机JWT密钥>" \
  ADMIN_PASSWORD="<强管理员密码>" \
  ./licenguard-server-linux-amd64
```

### 2.3 方式三：Docker Compose 生产级部署（PostgreSQL 16 + Redis 7）

生产环境建议通过环境变量注入强随机密钥，不要使用默认值：

```powershell
cd d:\AuthorizationManage\deploy
$env:LICENGUARD_MASTER_KEY = "<请替换为32字节以上强随机密钥>"
$env:JWT_SECRET = "<请替换为强随机JWT密钥>"
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_PASSWORD = "<请替换为强密码>"
docker compose up -d --build
```

默认暴露端口：
- 服务端 API：`http://<宿主机>:8080`
- 管理后台 Web：`http://<宿主机>:5173`（实际生产建议在其前端挂载 Nginx / API Gateway 终止 **TLS 1.3**）

### 2.4 服务端环境变量完整参考

以下全部 17 项环境变量均与 [`server/internal/config/config.go`](server/internal/config/config.go) 一致：

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `HOST` | `""`（监听所有网卡） | HTTP 服务监听地址，如 `127.0.0.1` 或 `0.0.0.0` |
| `PORT` | `8080` | HTTP 服务监听端口 |
| `STORAGE_DRIVER` | `memory` | 存储驱动：`memory`（内存 + 可选 JSON 快照）或 `postgres` |
| `DATA_FILE` | `""` | 仅 `memory` 模式生效，快照 JSON 持久化路径 |
| `DATABASE_URL` | `postgres://postgres:postgres@localhost:5432/licenguard?sslmode=disable` | PostgreSQL 16 连接串（`STORAGE_DRIVER=postgres` 时生效） |
| `REDIS_ADDR` | `""` | Redis 7 地址（如 `redis:6379`）；为空时使用内存锁/缓冲 |
| `REDIS_PASSWORD` | `""` | Redis 访问密码 |
| `REDIS_DB` | `0` | Redis 数据库编号 |
| `LICENGUARD_MASTER_KEY` | 开发默认值（**生产必改**） | AES-256-GCM 主密钥，用于信封加密各产品的 Ed25519 私钥 |
| `JWT_SECRET` | 开发默认值（**生产必改**） | 管理后台 JWT 签名密钥 |
| `ADMIN_USERNAME` | `admin` | 初始管理员用户名 |
| `ADMIN_PASSWORD` | `Admin@123456`（**生产必改**） | 初始管理员密码 |
| `LICENGUARD_ISSUER` | `licenguard.local` | 写入证书载荷 `iss` 字段的签发者标识 |
| `DEFAULT_LEASE_HOURS` | `24` | 在线/混合模式签发的短期 Lease 有效期（小时） |
| `HEARTBEAT_INTERVAL_SEC` | `3600` | 返回给客户端的建议心跳间隔（秒） |
| `HEARTBEAT_FLUSH_INTERVAL_SEC` | `30` | 心跳缓冲异步批量刷入数据库的间隔（秒） |
| `CLIENT_RATE_LIMIT_PER_MIN` | `120` | `/api/v1/client/*` 每分钟限流阈值 |

> 说明：服务端已配置 `SetTrustedProxies(["127.0.0.1", "::1"])`。如前方部署了其他网段的反向代理，请确保代理与服务端拓扑匹配。

---

## 3. 管理后台全生命周期操作指南

登录管理后台（`http://localhost:5173`）后，标准业务闭环如下：

1. **创建产品并保存公钥**（`产品与策略`）
   - 创建产品（如 `code: DATAV-PRO`），服务端自动生成独立的 Ed25519 签名密钥对（私钥经 `LICENGUARD_MASTER_KEY` 信封加密存储，不对外返回）。
   - 在密钥环中记录 **`kid`** 与 **`public_key_raw_b64`**（或 `public_key_pem`），用于嵌入客户端 SDK。
   - 按需维护产品功能开关字典（布尔值，如 `ai_copilot`）与配额字典（整数，如 `max_users`）及套餐策略模板（Policy）。
2. **创建客户**（`客户管理`）
   - 录入客户编码、名称及联系方式。
3. **签发授权**（`授权管理`）
   - 选择产品、客户、模式（`ONLINE` / `HYBRID` / `OFFLINE`）、有效期、维保升级截止期（`maintenance_until`）、断网宽限期（`grace_period_sec`，如 `604800` = 7 天）、最大激活席位（`max_activations`）、换机上限（`rehost_limit`）及 `features` / `quotas`。
   - **重要**：激活码明文（`plain_license_key`，如 `LG-DATAV-XXXX-XXXX-XXXX-XXXX`）仅在创建时返回一次，服务端仅存 SHA-256 哈希，请立即妥善交付客户。
4. **纯内网离线发证**
   - 客户在无网客户端导出机器请求 JSON（`.req`）。
   - 管理员在后台上传/粘贴 `.req` 内容并关联目标授权，签发下载 PEM 包裹的 `.lic` 证书。
5. **动态运营与变更**
   - **动态调权**：随时修改 `features`、`quotas`、`max_activations`、`rehost_limit`（自动递增 `revision`），在线客户端下次心跳自动同步生效。
   - **续期 / 冻结 / 恢复 / 吊销**：吊销后写入递增 `revocation_seq` 黑名单，在线客户端下次心跳收到服务端签名吊销指令后立即清除本地凭证。
6. **席位管理与换机核销**
   - 查看每张授权绑定的设备（Hostname、OS、版本、最近心跳时间、IP），支持**强制踢下线**。
   - 离线换机时，客户先在旧机执行解绑生成 `.receipt` 回执并写入本地不可逆 Tombstone；管理员在后台提交 `.receipt` 核销后释放席位并扣减换机次数。
7. **无感密钥轮换**
   - 在产品密钥环执行轮换后，新密钥变为 `ACTIVE`（用于新签发），旧密钥变为 `VERIFY_ONLY`（仅用于验证已交付的历史证书）。客户端发版前请同时保留新旧公钥在 Keyring 中。

---

## 4. Unity 接入指南（Rust 原生核心 + P/Invoke）

`com.licenguard.sdk` 已预置 **Windows `x86_64`** 与 **Android `arm64-v8a` / `armeabi-v7a`** 原生动态库及对应 `.meta` 配置，兼容 **Unity 2021.3+**、`NET Standard 2.1`、`C# 9.0` 与 **IL2CPP High 裁剪等级**。

### 4.1 安装方式（三选一）

1. **Git URL 一键安装（推荐）**
   - 打开 Unity **Package Manager** → `+` → **Add package from git URL...**
   - 输入：
     ```text
     https://github.com/gamefab-cn/Software-License-Management.git?path=sdk/unity/com.licenguard.sdk#v1.1.1
     ```
2. **Release `.tgz` 离线安装包**
   - 从 [Releases `v1.1.1`](https://github.com/gamefab-cn/Software-License-Management/releases/tag/v1.1.1) 下载 `com.licenguard.sdk-1.1.1.tgz`。
   - 打开 Unity **Package Manager** → `+` → **Add package from tarball...** 选择该文件。
3. **本地磁盘引入（源码定制/自编译原生库）**
   - 打开 Unity **Package Manager** → `+` → **Add package from disk...** 选择 `sdk/unity/com.licenguard.sdk/package.json`。

### 4.2 Unity Player Settings 推荐配置

| 平台 | 配置项 | 推荐值 |
| :--- | :--- | :--- |
| **Windows** | Scripting Backend | `IL2CPP`（商业发版禁止使用 Mono） |
| **Windows** | Target Architecture | `x86_64` |
| **Android** | Scripting Backend | `IL2CPP` |
| **Android** | Target Architectures | 勾选 `ARM64`（可选同时勾选 `ARMv7`） |
| **通用** | Api Compatibility Level | `.NET Standard 2.1` |
| **通用** | Managed Stripping Level | 支持 `Minimal` ~ `High`（包内 `Runtime/link.xml` 自动保留程序集，且 `SimpleJson` 零反射） |

> Android `arm64-v8a` 的 `liblicenguard_core.so` 已使用 `-Wl,-z,max-page-size=16384` 链接，满足 Google Play Android 15+ 的 **16KB ELF 页对齐**要求。

### 4.3 生产环境加固构建（内嵌混淆公钥与密钥）

> [!IMPORTANT]
> GitHub Release 与仓库预编译的 `.dll` / `.so` **默认未开启** `--features embedded-keys-only`（便于开发联调传入 `PublicKeyring`）。**正式商业发版前务必使用 `-EmbeddedKeysOnly` 重新编译原生库**，此时 Rust 会在编译期把公钥、资源解封密钥和 HWM 盐值按双分片 XOR + 位置掩码混淆写入二进制，并**彻底忽略** C# 层传入的 `PublicKeyring` 与测试覆盖函数 `lg_set_test_overrides`。

**前置编译环境**：
- Rust stable 工具链（`x86_64-pc-windows-msvc`、`aarch64-linux-android`、`armv7-linux-androideabi` 目标）
- Windows：MSVC Build Tools（C++ 桌面工具集）
- Android：Android NDK（如 `r27c`，通过 `ANDROID_NDK_HOME` 或 `NDK_HOME` 指定，脚本也会自动探测 `D:\.android\android-ndk-r27c`）

```powershell
# 1. 编译加固版 Windows x86_64 动态库 -> 自动复制到 Plugins/x86_64/licenguard_core.dll
powershell -ExecutionPolicy Bypass -File sdk\core-rust\scripts\build-windows.ps1 `
  -EmbeddedKeysOnly `
  -EmbedKeysJson '{"key_prod_2026_01":"<BASE64_OR_PEM_PUBKEY>"}' `
  -EmbedAppSecret "<YOUR_STRONG_RANDOM_APP_SECRET>" `
  -EmbedHwmSalt "<YOUR_UNIQUE_PRODUCT_HWM_SALT>"

# 2. 编译加固版 Android arm64-v8a + armeabi-v7a 动态库 -> 自动复制到 Plugins/Android/libs/<abi>/
powershell -ExecutionPolicy Bypass -File sdk\core-rust\scripts\build-android.ps1 `
  -EmbeddedKeysOnly `
  -EmbedKeysJson '{"key_prod_2026_01":"<BASE64_OR_PEM_PUBKEY>"}' `
  -EmbedAppSecret "<YOUR_STRONG_RANDOM_APP_SECRET>" `
  -EmbedHwmSalt "<YOUR_UNIQUE_PRODUCT_HWM_SALT>"
```

如需同时预置新旧轮换公钥，在 `EmbedKeysJson` 中传入多个键值对即可：`{"key_01":"...","key_02":"..."}`。

### 4.4 接入方式 A：挂载 `LicenGuardBehaviour` 组件（零代码起步）

1. 在启动场景创建空物体 `LicenGuardManager`，挂载 `LicenGuardBehaviour`。
2. 在 Inspector 配置：
   - `Product Code`：后台创建的产品编码（如 `DATAV-PRO`）
   - `Server Url`：授权服务端 HTTPS 地址
   - `App Version`：留空则自动使用 `Application.version`
   - `Heartbeat Interval Seconds`：定期心跳间隔（默认 `3600` 秒）
   - `Auto Load Cached On Start`：启动时自动加载本地缓存凭证并执行 6 步验证
   - `Strict Anti Debug`：生产发布可勾选启用严格反调试
   - `Dev Public Keyring`：仅开发调试时填写（生产加固包自动忽略）
3. 绑定事件 `OnLicenseUpdated(LicenseStatus)` 与 `OnLicenseError(string code, string message)`。
4. 其他业务脚本通过 `LicenGuardBehaviour.Instance.Client` 访问底层客户端实例。

### 4.5 接入方式 B：代码直接调用 `LicenGuardNativeClient`

#### 在线激活、缓存加载、心跳续期与在线解绑

```csharp
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using LicenGuard.Unity;
using UnityEngine;

public sealed class LicenseController : MonoBehaviour
{
    private LicenGuardNativeClient _client;

    private async void Start()
    {
        _client = new LicenGuardNativeClient(new UnitySdkConfig
        {
            ProductCode = "DATAV-PRO",
            ServerUrl = "https://license.example.com",
            AppVersion = Application.version,
            StrictAntiDebug = !Debug.isDebugBuild,
            // 开发阶段传入公钥；生产加固构建 (-EmbeddedKeysOnly) 会自动忽略此字段
            PublicKeyring = new Dictionary<string, string>
            {
                { "key_datav_2026_01", "<BASE64_OR_PEM_PUBKEY>" }
            }
        });

        try
        {
            // 1. 优先尝试加载本地缓存凭证
            if (_client.TryLoadCachedLicense(out var cached))
            {
                Debug.Log($"缓存授权有效: edition={cached.Edition}, grace={cached.InGracePeriod}");
                // 2. 联网心跳续期（断网抛 HttpRequestException 时 SDK 自动回退宽限期校验）
                var refreshed = await _client.HeartbeatAsync();
                Debug.Log($"心跳刷新完成: rev={refreshed.Revision}");
            }
            else
            {
                // 3. 首次在线激活
                var status = await _client.ActivateOnlineAsync("LG-DATAV-XXXX-XXXX-XXXX-XXXX");
                Debug.Log($"激活成功: customer={status.CustomerName}, expires={status.ExpiresAt}");
            }

            // 4. 查询功能开关与配额
            bool aiEnabled = _client.HasFeature("ai_copilot");
            if (_client.TryGetQuota("max_users", out long maxUsers))
            {
                _client.CheckQuota("max_users", currentUsage: 10);
            }
        }
        catch (LicenseException ex)
        {
            Debug.LogError($"授权校验失败 [{ex.Code}]: {ex.Message}");
            HandleLicenseError(ex.Code);
        }
    }

    public async Task DeactivateAsync()
    {
        await _client.DeactivateOnlineAsync();
    }

    private void HandleLicenseError(string code)
    {
        switch (code)
        {
            case NativeErrorCodes.LicExpired:
            case NativeErrorCodes.LicRevoked:
            case NativeErrorCodes.LicSuspended:
                // 锁定高阶功能并引导续费或联系管理员
                break;
            case NativeErrorCodes.ClockRollbackDetected:
                // 提示校准系统时间并联网校验
                break;
            case NativeErrorCodes.FingerprintMismatch:
                // 提示硬件变动过大或证书被拷贝到其他设备
                break;
        }
    }

    private void OnDestroy()
    {
        _client?.Dispose();
    }
}
```

#### 纯内网离线激活与换机（导出 `.req` → 导入 `.lic` → 导出 `.receipt`）

```csharp
using System.IO;
using LicenGuard.Unity;
using UnityEngine;

// 1. 导出机器请求文件 (.req) 交给商务/管理员在后台签发 .lic
string reqJson = _client.ExportMachineRequestJson();
string reqPath = Path.Combine(Application.persistentDataPath, "machine.req");
File.WriteAllText(reqPath, reqJson);

// 2. 导入管理员签发的 .lic（支持原始 LG1.xxx.yyy 或 PEM 包裹文本）
string licPem = File.ReadAllText(Path.Combine(Application.persistentDataPath, "customer.lic"));
LicenseStatus status = _client.ImportOfflineLicense(licPem);
Debug.Log($"离线激活成功: mode={status.Mode}, actId={status.ActivationId}");

// 3. 离线换机：写入本地不可逆 Tombstone 并生成解绑回执 (.receipt) 提交后台核销
string receiptJson = _client.DeactivateOfflineJson();
File.WriteAllText(Path.Combine(Application.persistentDataPath, "deactivate.receipt"), receiptJson);
```

### 4.6 反 Patch 最佳实践：使用 `lg_seal` + `UnsealProtectedData`

仅靠 `if (_client.HasFeature("pro_level"))` 仍可能在 C# 调用点被 Patch 绕过。推荐把关键业务配置、参数表或小型资源用 `lg_seal` 按**产品 + 功能键 + 上下文 AAD** 加密成 `.lgs1`（AES-256-GCM），由 Rust 原生库在通过**签名 + 运行时单调时钟过期复查 + 功能开关校验**后直接解密返回字节：

**1) 打包加密受保护资源（与 `-EmbedAppSecret` 使用同一密钥）**

使用 Release 附带的 `lg_seal-windows-x86_64.exe`（或 `cargo run --bin lg_seal -- ...`）：

```powershell
.\lg_seal-windows-x86_64.exe `
  --product DATAV-PRO `
  --feature ai_copilot `
  --context level_01 `
  --secret "<YOUR_STRONG_RANDOM_APP_SECRET>" `
  --in level_01_config.json `
  --out Assets\StreamingAssets\level_01_config.lgs1
```

> 若使用默认开发秘钥联调，可省略 `--secret` 参数。

**2) 在 Unity 运行时由 Rust 原生解封**

```csharp
byte[] sealedBytes = File.ReadAllBytes(Path.Combine(Application.streamingAssetsPath, "level_01_config.lgs1"));
// 若授权失效、过期、被调试或未开通 ai_copilot，将在 Rust 内部直接拒绝解密
byte[] plainBytes = _client.UnsealProtectedData("ai_copilot", "level_01", sealedBytes);
string configJson = System.Text.Encoding.UTF8.GetString(plainBytes);

// 如需自行派生 32 字节密钥加密自定义数据流：
byte[] featureKey32 = _client.DeriveFeatureKey("ai_copilot", "custom_stream_v1");
```

### 4.7 Android 硬件指纹采集说明

- `AndroidDeviceBridge` 在 `UNITY_ANDROID && !UNITY_EDITOR` 下自动采集以下非敏感标识并传给 Rust 核心：
  - `Settings.Secure.ANDROID_ID`
  - Widevine DRM `deviceUniqueId`（不可用时自动降级，不影响运行）
  - `SystemInfo.deviceUniqueIdentifier` / `deviceName` / `operatingSystem`
- Rust 原生层同时读取 `__system_property_get`（`ro.product.board` / `ro.hardware` / `ro.product.manufacturer` / `ro.product.model` / `ro.product.device` / `ro.soc.model`）、`statvfs` 与 `/proc/cpuinfo`。
- **无需申请 `READ_PHONE_STATE` 等危险权限**，与服务端统一的 35/25/20/20 加权匹配模型保持兼容（发往服务端的 `env` 字段自动规范化为 `PHYSICAL`）。

---

## 5. .NET 10 纯托管 C# SDK 接入指南

适用于非 Unity 的 `.NET 10` 桌面软件、服务或命令行工具。

### 5.1 安装

- **方式 A**：从 [Releases `v1.1.0`](https://github.com/gamefab-cn/Software-License-Management/releases/tag/v1.1.0) 下载 `LicenGuard.Sdk.1.1.0.nupkg` 放入本地 NuGet 源后安装。
- **方式 B**：直接引用工程 [`sdk/csharp/src/LicenGuard.Sdk/LicenGuard.Sdk.csproj`](sdk/csharp/src/LicenGuard.Sdk/LicenGuard.Sdk.csproj)。

### 5.2 在线与离线使用示例

```csharp
using LicenGuard.Sdk;
using LicenGuard.Sdk.Models;

using var sdk = new LicenGuardClient(new SdkConfig
{
    ProductCode = "DATAV-PRO",
    ServerUrl = "https://license.example.com",
    AppVersion = "2.1.0",
    AppBuildTime = DateTimeOffset.UtcNow, // 可选：用于校验维保截止期 maintenance_until
    PublicKeyring = new Dictionary<string, string>
    {
        ["key_datav_2026_01"] = "<BASE64_OR_PEM_PUBKEY>"
    }
});

// 在线激活与心跳同步
var status = await sdk.ActivateOnlineAsync("LG-DATAV-XXXX-XXXX-XXXX-XXXX");
Console.WriteLine($"Edition={status.Edition}, ai_copilot={sdk.HasFeature("ai_copilot")}");
var hb = await sdk.HeartbeatAsync();

// 离线导出 .req -> 管理员发证 -> 导入 .lic -> 离线换机导出 .receipt
string reqJson = sdk.ExportMachineRequestJson();
LicenseStatus offStatus = sdk.ImportOfflineLicense(licPemContent);
string receiptJson = sdk.DeactivateOfflineJson();
```

### 5.3 运行端到端 Demo

```powershell
# 确保 Go 服务端已在 http://127.0.0.1:8080 启动
cd d:\AuthorizationManage\sdk\csharp
dotnet run --project samples/LicenGuard.Demo -- --server http://127.0.0.1:8080
```

---

## 6. 客户端错误码与处置建议

所有错误均以 `LicenseException`（`ex.Code`）抛出，与服务端及 Rust 核心完全一致：

| 错误码 | 含义 | 客户端建议处置 |
| :--- | :--- | :--- |
| `OK` | 校验通过 | 正常运行 |
| `LIC_NOT_FOUND` | 激活码不存在或产品不匹配 | 提示核对激活码及产品编码 |
| `LIC_EXPIRED` | 授权或在线 Lease 已过宽限期 | 锁定受保护功能并引导续费/联网续签 |
| `LIC_NOT_YET_VALID` | 尚未到达生效时间（`nbf`） | 提示确认授权生效期与系统时间 |
| `LIC_MAINTENANCE_EXPIRED` | 软件构建时间晚于维保截止期 | 提示续签维保或回退至维保期内的旧版本 |
| `LIC_REVOKED` | 授权已被吊销（或设备被强退） | 清除本地凭证并锁定功能 |
| `LIC_SUSPENDED` | 授权被临时冻结 | 锁定功能并提示联系商务 |
| `SEAT_LIMIT_EXCEEDED` | 激活席位已达上限 | 引导旧设备解绑或后台增购席位 |
| `REHOST_LIMIT_EXCEEDED` | 换机次数已耗尽 | 联系管理员处理 |
| `FINGERPRINT_MISMATCH` | 硬件指纹加权匹配低于阈值（默认 `< 70`） | 疑似拷贝证书到其他设备或大幅更换硬件 |
| `CLOCK_ROLLBACK_DETECTED` | 检测到时钟回拨或 HWM 锚点被删除/篡改 | 锁定离线运行，要求校准时间并联网校验 |
| `NONCE_REPLAY_OR_SIG_INVALID` | 验签失败、`nonce` 不匹配或严格模式下检测到调试器 | 拒绝加载（防篡改/防重放/防 Hosts 劫持） |
| `LICENSE_TOMBSTONED` | 该证书已在本机离线销毁（或 Tombstone 文件被篡改） | 拒绝重复导入旧证书，需新签发证书 |
| `QUOTA_EXCEEDED` | 当前用量超出授权配额 | 提示拦截超额操作或扩容 |
| `NOT_ACTIVATED` | 当前尚未加载有效授权 | 引导进入激活界面 |
| `KEY_NOT_FOUND` | 证书 `kid` 不在受信任公钥环中 | 检查客户端公钥环是否包含对应轮换密钥 |
| `FEATURE_NOT_ENABLED` | 授权未开启目标功能开关 | 禁止访问功能或解封对应资源 |
| `DECRYPTION_FAILED` | `LGS1` 密文格式/密钥/AAD 不匹配或数据被篡改 | 拒绝加载受保护资源 |
| `INVALID_ARGUMENT` | 传入参数无效或缺失 | 检查初始化配置及入参 |
| `INTERNAL_ERROR` | 内部错误（含原生 `catch_unwind` 兜底拦截） | 记录日志并上报排查 |

---

## 7. HTTP API 速查

### 7.1 客户端开放接口（签名信封响应，无需登录态）

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /healthz` | 服务健康检查 |
| `POST /api/v1/client/activate` | 激活码在线激活，签发带 `nonce` 的短期 Lease |
| `POST /api/v1/client/heartbeat` | 心跳保活、吊销检测与最新权限同步 |
| `POST /api/v1/client/deactivate` | 在线解绑当前设备并释放席位 |
| `POST /api/v1/client/validate` | 轻量级校验激活码状态与权限概览 |

### 7.2 管理端接口（除登录外均需 `Authorization: Bearer <JWT>`）

| 分组 | 方法与路径 |
| :--- | :--- |
| **认证与看板** | `POST /api/v1/admin/auth/login`、`GET /api/v1/admin/auth/me`、`GET /api/v1/admin/dashboard/metrics` |
| **产品 / 密钥 / 功能字典** | `GET/POST /api/v1/admin/products`、`GET /api/v1/admin/products/:id/keys`、`POST /api/v1/admin/products/:id/keys/rotate`、`GET/POST /api/v1/admin/products/:id/features` |
| **策略与客户** | `GET/POST /api/v1/admin/policies`、`GET/POST /api/v1/admin/customers` |
| **授权全生命周期** | `GET/POST /api/v1/admin/licenses`、`GET /api/v1/admin/licenses/:id`、`POST /api/v1/admin/licenses/:id/renew`、`POST /api/v1/admin/licenses/:id/entitlements`、`POST /api/v1/admin/licenses/:id/suspend\|resume\|revoke` |
| **离线与换机** | `POST /api/v1/admin/licenses/offline-issue`、`POST /api/v1/admin/licenses/:id/rehost-verify` |
| **席位 / 快照 / 审计** | `GET /api/v1/admin/licenses/:id/activations`、`GET /api/v1/admin/licenses/:id/artifacts`、`POST /api/v1/admin/activations/:actId/force-revoke`、`GET /api/v1/admin/audit-logs` |

---

## 8. 开发测试与验证命令

```powershell
# 1. Go 服务端单元测试
cd d:\AuthorizationManage\server
go test ./...

# 2. Rust 原生核心测试、生产加固特性检查与动态库编译
cd d:\AuthorizationManage\sdk\core-rust
cargo test
cargo check --lib --features embedded-keys-only
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-android.ps1

# 3. Unity (.NET Standard 2.1 / C# 9.0) 编译检查与原生 P/Invoke + Go 实时 E2E 测试
dotnet build d:\AuthorizationManage\sdk\unity\tests\LicenGuard.Unity.Lib\LicenGuard.Unity.Lib.csproj
dotnet test d:\AuthorizationManage\sdk\unity\tests\LicenGuard.Unity.NativeTests\LicenGuard.Unity.NativeTests.csproj

# 4. .NET 10 纯托管 C# SDK 单元测试
dotnet test d:\AuthorizationManage\sdk\csharp\LicenGuard.sln
```

---

## 9. 常见问题（FAQ）

1. **Unity 报 `DllNotFoundException: licenguard_core` 怎么办？**
   - 检查 `Plugins/x86_64/licenguard_core.dll.meta` 是否勾选 `Editor (Windows x86_64)` 与 `Standalone (Win64)`；Android 检查 `Plugins/Android/libs/arm64-v8a/liblicenguard_core.so` 和 `armeabi-v7a/liblicenguard_core.so` 的对应 `Android` + `CPU` 勾选状态。
   - 若使用 Release 独立 `.dll`/`.so` 手动放入 `Assets/Plugins/`，务必把文件名改回 `licenguard_core.dll` / `liblicenguard_core.so`（推荐直接安装 UPM 包，结构与 `.meta` 已预设完毕）。

2. **离线模式下为什么导入旧证书提示 `CLOCK_ROLLBACK_DETECTED`？**
   - SDK 在本地存储目录（Unity 默认 `Application.persistentDataPath/licenguard`）维护 `.hwm_<PROD>.dat` 与 `.hwm_<PROD>.bak` 双锚点。系统时间被调回、只删除了其中一个文件，或手动改动了内容，均会触发保护；请校准系统时间并重新联网激活或由管理员排查后重置。

3. **为什么离线解绑后重新导入同一张 `.lic` 报 `LICENSE_TOMBSTONED`？**
   - 这是预期的防赖账机制：执行 `DeactivateOffline()` / `DeactivateOfflineJson()` 后，本地会写入受 HMAC 保护的双锚点 Tombstone（`.tombstones_<PROD>.dat/.bak`），防止旧机器生成解绑回执后继续使用旧证书。

4. **如何安全轮换产品 Ed25519 签名密钥？**
   - 先在客户端发版时通过 `-EmbedKeysJson`（或 Keyring）**同时内置旧 `kid` 与新 `kid` 公钥**；再在管理后台执行密钥轮换（旧密钥转 `VERIFY_ONLY`，新密钥转 `ACTIVE`），即可实现历史离线证书无缝过渡、新签发自动切换新密钥。

5. **断网情况下在线/混合模式还能继续运行吗？**
   - 可以。在 `grace_period_sec`（如 7 天）宽限期内，网络异常时 `HeartbeatAsync()` 会自动调用 Rust 内部降级逻辑校验本地缓存凭证，`status.InGracePeriod` 会标记为 `true`；超过宽限期或系统时间回拨则会抛出 `LIC_EXPIRED` / `CLOCK_ROLLBACK_DETECTED`。

6. **Unity 本地测试时开启 `StrictAntiDebug = true` 需要注意什么？**
   - 若在附加了原生调试器的环境下运行，`IsDebuggerPresent` / `TracerPid` 会触发 `NONCE_REPLAY_OR_SIG_INVALID`；建议开发/调试包传入 `StrictAntiDebug = !Debug.isDebugBuild`，仅在正式发布包启用。
