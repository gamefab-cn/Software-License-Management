# LicenGuard 企业级软件授权管理平台架构设计方案

> **文档版本**：v1.0  
> **定位**：支持「在线激活 / 心跳续期 + 内网离线证书导入」混合模式的企业级软件授权管理与风控平台  
> **适用读者**：架构师、服务端研发、前端研发、客户端 SDK 研发、安全与运维工程师  

---

## 1. 项目背景与设计目标

### 1.1 平台定位

**LicenGuard** 是一套面向商业软件（桌面客户端、私有化部署服务、边缘节点、SaaS 混合交付件）的统一软件授权管理与版权保护平台。平台旨在解决商业软件交付中的核心诉求：**可信防篡改、灵活商业模式编排、弱网/断网环境可用性、设备防滥用以及全生命周期可审计**。

### 1.2 核心能力矩阵

| 能力维度 | 能力项 | 设计说明 |
| :--- | :--- | :--- |
| **校验与运行模式** | **在线模式 (`ONLINE`)** | 支持激活码在线激活、短期 Lease 凭证自动续期、在线心跳保活与服务端实时吊销下发 |
| | **混合宽限 (`HYBRID`)** | 在线激活并签发带签名的本地凭证；网络中断时进入 `grace_period_sec`（如 7 天）离线宽限降级运行 |
| | **纯内网离线 (`OFFLINE`)** | 政企/涉密无网环境（Air-Gapped），客户端导出机器请求文件（`.req`），后台审批签发 `.lic` 证书离线导入 |
| **授权控制维度** | **时间与维保 (`exp` / `maintenance_until`)** | 区分**软件使用有效期**（到期不可用）与**维保升级截止期**（到期后仍可用旧版，但禁止升级高于该日期构建的新版） |
| | **功能模块开关 (`features`)** | 基于键值的 Feature Flags / Entitlements，精细控制产品模块、高阶能力、插件启用状态 |
| | **静态配额限制 (`quotas`)** | 控制最大用户数、最大纳管设备数、并发线程/节点上限、单实例资源上限等 |
| | **设备绑定 (`Node-locked`)** | 支持硬件指纹绑定与席位池（`max_activations`）；支持可控的换机解绑（`rehost_limit`）与设备降级/强退 |

### 1.3 非功能性设计目标

1. **密码学级防篡改与防伪造**：服务端与客户端采用非对称签名分离架构；客户端仅内嵌公钥，任何伪造证书或修改本地 HTTP 响应（如 Hosts 劫持伪造 200 OK）均无法通过签名校验。
2. **私钥物理/逻辑隔离**：产品签名私钥绝不以明文存入业务数据库或代码仓库，生产环境托管于 KMS/HSM/Vault Transit，支持按产品隔离与无缝轮换。
3. **高可用与断网容忍**：在线节点支持多级缓存与宽限期；万级客户端同时心跳时，通过 Redis 缓冲异步批量落库消除写放大，保障 PostgreSQL 稳定。
4. **全链路不可篡改审计**：所有发证、续期、变更、换机、吊销及异常风控事件均记录包含操作人、IP、前后快照哈希的审计日志。

---

## 2. 总体系统架构设计

### 2.1 分层系统架构图

```mermaid
flowchart TB
    subgraph ClientLayer["客户端层 (被授权软件 + Client SDK)"]
        App["业务主程序"]
        SDK["LicenGuard Client SDK"]
        Verifier["非对称验签器 (Ed25519 / SM2)"]
        FP["硬件指纹采集器 (加权因子)"]
        HWM["反时间回拨存储 (HWM + Monotonic)"]
        OfflineImp["离线 .req 导出 / .lic 导入器"]
        App <--> SDK
        SDK --> Verifier
        SDK --> FP
        SDK --> HWM
        SDK --> OfflineImp
    end

    subgraph EdgeLayer["接入安全层 (API Gateway / Nginx)"]
        GW["网关: TLS 1.3 / WAF / 路由隔离"]
        RateLimit["限流防刷 (/client/* 与 /admin/* 分域)"]
        GW --> RateLimit
    end

    subgraph WebLayer["前端应用层"]
        AdminUI["运营管理后台 Admin Portal (Vue 3 / React)"]
        CustomerUI["客户自助门户 Customer Portal (二期)"]
    end

    subgraph CoreLayer["核心业务服务层 (Go / Spring Boot 3)"]
        ProductSvc["产品与策略服务"]
        LicenseSvc["授权生命周期服务"]
        ActivateSvc["激活与心跳服务"]
        OfflineSvc["离线签发与回执核销服务"]
        ApprovalSvc["审批与异常风控服务"]
        AuditSvc["审计与通知服务 (Email / Webhook)"]
    end

    subgraph CryptoLayer["密码与密钥隔离层"]
        CryptoSvc["Crypto / Signing Service (CryptoProvider 抽象)"]
        KMS["HSM / Cloud KMS / Vault Transit (生产)"]
        Envelope["Envelope Encryption 信封加密 (开发/私有化)"]
        CryptoSvc --> KMS
        CryptoSvc --> Envelope
    end

    subgraph DataLayer["数据与中间件层"]
        PG[("PostgreSQL 16 (主从/业务核心库)")]
        Redis[("Redis 7 (分布式锁 / 限流 / 心跳缓冲 / 吊销缓存)")]
        MQ["异步任务队列 (批量刷库 / 通知投递)"]
    end

    SDK -- "HTTPS + Nonce 防重放" --> GW
    AdminUI -- "HTTPS + OIDC/JWT + RBAC" --> GW
    CustomerUI -. "HTTPS" .-> GW

    RateLimit -- "/api/v1/client/*" --> ActivateSvc
    RateLimit -- "/api/v1/admin/*" --> ProductSvc
    RateLimit -- "/api/v1/admin/*" --> LicenseSvc
    RateLimit -- "/api/v1/admin/*" --> OfflineSvc
    RateLimit -- "/api/v1/admin/*" --> ApprovalSvc

    LicenseSvc --> CryptoSvc
    ActivateSvc --> CryptoSvc
    OfflineSvc --> CryptoSvc

    ProductSvc --> PG
    LicenseSvc --> PG
    ApprovalSvc --> PG
    AuditSvc --> PG
    ActivateSvc --> Redis
    ActivateSvc --> PG
    LicenseSvc --> Redis
    ApprovalSvc --> MQ
    AuditSvc --> MQ
```

### 2.2 技术栈选型对比与推荐

| 层级 | 候选方案 | 推荐选型 | 选型依据 |
| :--- | :--- | :--- | :--- |
| **核心服务端** | **Go (Gin/Fiber + sqlc/GORM)** vs. **Java (Spring Boot 3)** | **首选 Go 1.23+**（团队偏重云原生/轻量高并发）<br>**备选 Spring Boot 3**（团队深耕企业 Java/复杂审批流） | **Go**：单一静态二进制、内存占用极低、原生密码库完备（`crypto/ed25519`）、极适合私有化与高并发心跳。<br>**Spring Boot 3**：生态成熟（BouncyCastle 对接国密 SM2 极稳、Spring Security/Flowable 丰富）。 |
| **管理后台前端** | **Vue 3 (Vite + TS + Element Plus/Naive UI)** vs. **React 18+ (Ant Design/shadcn)** | **Vue 3** 或 **React 18+ (TypeScript)** | 均成熟稳定；推荐 TypeScript + OpenAPI 自动生成客户端请求类型，确保前后端契约零偏差。 |
| **主数据库** | **PostgreSQL 16** | **PostgreSQL 16** | 原生 `JSONB` 索引（完美承载动态 `features`/`quotas`）、强事务与行锁、原生时间范围表分区（审计日志）。 |
| **缓存与锁** | **Redis 7** | **Redis 7** | 提供 Lua 原子限流、分布式锁防席位超发、Hash/ZSet 承载万级心跳写缓冲以及 `revocation_seq` 高速查询。 |
| **客户端 SDK** | **Rust Core + C ABI FFI** vs. **原生多语言 SDK** | **Rust Core + FFI**（C/C++/Python/Go/C#）+ **纯 JVM/JS 原生轻量版** | 密码学验签、Canonical JSON、硬件指纹与防回拨逻辑集中在 Rust 维护一份核心源码，避免多语言安全逻辑漂移，辅以标准 Test Vectors 交叉验证。 |

---

## 3. 密码学与安全防破解体系

> [!IMPORTANT]
> 本章是软件授权平台的生命线。任何业务校验最终都依赖**密码学不可伪造性**与**客户端抗篡改深度**的结合。

### 3.1 签名算法选型与可插拔扩展

平台通过 `CryptoProvider` 抽象接口与证书头部的 `alg` 字段实现算法解耦：

1. **主推默认算法：`Ed25519` (RFC 8032)**
   - **密钥与签名紧凑**：公钥仅 **32 Bytes**，签名仅 **64 Bytes**，极度适合粘贴式激活响应和短文本 `.lic` 文件。
   - **安全无随机源依赖**：确定性签名，彻底消除 ECDSA 因 PRNG 熵不足导致私钥泄露的历史级隐患。
   - **极速验签**：单核每秒可执行数万次验签，客户端无感启动。
2. **备选兼容算法：`RSA-PSS-2048 / 3072` (SHA-256)**
   - 适配老旧工业软件或仅内置标准 RSA 验签库的受限环境。
3. **信创/政企合规扩展：`SM2` (签名) + `SM3` (摘要) + `SM4` (可选载荷加密)**
   - 针对国密合规需求，服务端通过 KMS/BouncyCastle/GmSSL 接入 `SM2`，客户端 SDK 同步预留 `alg: "SM2-SM3"` 验签管线。

### 3.2 分层密钥体系与无缝轮换机制

严禁全局共用单对签名密钥！必须执行**按产品隔离 + Key ID (`kid`) 版本化**：

- **Root / KEK（密钥加密密钥）**：托管于生产环境 Cloud KMS / HSM / HashiCorp Vault Transit（或私有化环境主密钥）；绝不落业务库。
- **Product Signing Key（产品签名密钥对）**：每个产品 (`product_id`) 独立生成密钥对，拥有全局唯一 `kid`（如 `key_erp_2026_01`）。

#### 密钥状态机与轮换流程

```
[ACTIVE (主签发+验签)] ──(触发轮换/生成新 key_02)──▶ [VERIFY_ONLY (仅用于历史证书验签)] ──(旧证书全部过期或紧急事故)──▶ [REVOKED (彻底拒绝)]
```

1. **公钥下发策略**：客户端 SDK 内部预置**公钥环（Keyring Map：`kid -> public_key`）**。
2. **在线自动轮换**：当客户端发起在线心跳/续期时，若服务端签发了新 `kid` 的证书且属于受信任轮换链（可附带旧主公钥对新公钥的交叉背书签名），SDK 动态更新本地受信任公钥缓存。
3. **离线平滑过渡**：旧私钥转为 `VERIFY_ONLY` 状态后，已交付客户的离线 `.lic` 证书在其有效期内仍能正常验签，新签发证书自动使用新 `ACTIVE` 密钥，实现零停机切换。

### 3.3 License 证书格式与完整 Payload 规范

#### 封装结构（Canonical JSON + 分离签名）

为避免跨语言 JSON 序列化空格、字段顺序差异导致验签失败，平台强制规定：
1. 将 Payload 按 **RFC 8785 (JSON Canonicalization Scheme, JCS)** 规范化为紧凑 UTF-8 字节流 `M`。
2. 对 `M` 计算签名 `Sig = Sign(PrivKey[kid], domain_prefix || M)`（加域分离前缀如 `licenguard.v1:` 防止跨协议签名混淆）。
3. 编码拼接：`LG1.<Base64URL(M)>.<Base64URL(Sig)>`。
4. 文本/文件导出时支持 PEM 文本包裹，提升客户复制与文件导入体验：

```text
-----BEGIN LICENGUARD LICENSE-----
LG1.eyJhbGciOiJFZDI1NTE5IiwiYmluZGluZyI6ey...
...Q2NzM5ODFhIn0.8s9xK2p...vQ9aA
-----END LICENGUARD LICENSE-----
```

> **关于“加密 vs. 签名”的边界说明**：  
> 签名保障证书**不可篡改**，但 Base64URL 载荷可被客户解码查看。若业务需**隐藏商业条款或内部配额字段**（防竞品分析），可在签名前/后叠加一层 `AES-256-GCM`（或 `SM4-GCM`）载荷加密，对称密钥由产品内置派生密钥或在线下发会话密钥提供；但切记：**不可仅加密不签名，必须先验签（或 AEAD + 非对称签名）以防密文篡改。**

#### 完整 Payload JSON 示例

```json
{
  "schema_version": "1.0",
  "lic_id": "lic_01JFC8Z9X2M4N6P8Q0R2S4T6V8",
  "revision": 3,
  "kid": "key_datav_2026_01",
  "alg": "Ed25519",
  "iss": "licenguard.example.com",
  "iat": 1797600000,
  "nbf": 1797600000,
  "exp": 1829136000,
  "maintenance_until": 1813324800,
  "grace_period_sec": 604800,
  "mode": "HYBRID",
  "customer": {
    "id": "cust_981203",
    "name": "某能源科技有限公司"
  },
  "product": {
    "code": "DATAV-PRO",
    "edition": "ENTERPRISE",
    "min_version": "2.0.0",
    "max_version": "3.x"
  },
  "binding": {
    "type": "NODE_LOCKED",
    "max_activations": 5,
    "activation_id": "act_01JFC9A1B2C3D4E5F6",
    "fp_algorithm": "V2_WEIGHTED",
    "fp_threshold": 70,
    "fp_factors": {
      "board_uuid": "sha256:9f86d081884c7d659a2feaa0c55ad015...",
      "disk_serial": "sha256:4b227777d4dd1fc61c6f884f48641d02...",
      "cpu_sig": "sha256:e3b0c44298fc1c149afbf4c8996fb924...",
      "mac_set": [
        "sha256:2c26b46b68ffc68ff99b453c1d304134..."
      ]
    },
    "env": "PHYSICAL"
  },
  "features": {
    "ai_copilot": true,
    "audit_export": true,
    "sso_oidc": true,
    "multi_tenant": false
  },
  "quotas": {
    "max_users": 200,
    "max_devices": 5000,
    "max_concurrent_jobs": 32
  },
  "revocation_seq": 1042,
  "nonce": "f9a1c3e58b2d4a7091c2e3f4a5b6c7d8"
}
```

#### 核心字段说明表

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `schema_version` | string | 证书结构版本，用于客户端向后兼容演进 |
| `lic_id` / `revision` | string / int | 授权唯一 ID 及单调递增修订号（防止用旧版本证书回滚覆盖新续期/降配证书） |
| `kid` / `alg` | string | 签名密钥 ID 与算法标识（`Ed25519`、`RSA-PSS-2048`、`SM2-SM3`） |
| `iat` / `nbf` / `exp` | int64 (Unix s) | 签发时间、生效时间、到期时间（永久授权可设 `exp: null` 或远期哨兵值并配合 `maintenance_until`） |
| `maintenance_until` | int64 \| null | 维保/升级截止时间；客户端对比自身编译构建时间 `BUILD_TIMESTAMP > maintenance_until` 则拒绝启动新版 |
| `grace_period_sec` | int | 断网宽限期秒数（如 `604800` = 7 天）；纯离线模式下通常为 `0` |
| `mode` | enum | `ONLINE` / `HYBRID` / `OFFLINE` |
| `binding` | object | 设备绑定策略、席位上限、指纹算法版本、匹配阈值与加盐哈希因子 |
| `features` / `quotas` | object | 功能布尔开关与静态数值配额字典 |
| `revocation_seq` | int64 | 服务端当前全局吊销序列号；若本地高水位序列已包含该 `lic_id` 吊销事件则立即失效 |
| `nonce` | string | 仅在线激活/心跳下发的短期凭证携带，必须与客户端本次请求携带的随机 `nonce` 严格一致 |

### 3.4 防重放与防本地假服务劫持（Anti-MITM / Anti-Fake-Server）

攻击者常通过修改本地 `/etc/hosts`、自签证书 MITM 或搭建 Mock HTTP Server 返回 `200 OK` 来欺骗客户端。LicenGuard 通过以下三重绑定彻底封堵：

1. **Challenge-Response（Nonce 回签）**：客户端每次请求 `/activate` 或 `/heartbeat` 时生成 128-bit 密码学随机 `nonce`；服务端将客户端 `nonce` 与权威 `server_time` 写入响应的签名信封（Signed Envelope）中，使用产品私钥签名返回。Mock Server 无私钥，无法签出合法的 `nonce` 响应。
2. **双向指纹与 TLS Pinning（可选增强）**：高安全客户端可启用服务端证书公钥固定（SPKI Pinning），拦截系统代理抓包。
3. **短期 Lease + 不可回滚 Revision**：在线/混合模式签发的本地 Lease 有效期较短（如 24h~72h + 宽限期），Heartbeat 每次刷新 Lease 并递增时间戳，重放昨日抓取的响应包将被本地时间锚点与 `nonce` 校验同时拒绝。

### 3.5 硬件指纹（Hardware Fingerprinting）加权容错设计

若直接对所有硬件信息拼接做单一 SHA-256，用户升级一块内存或重装虚拟网卡（VPN/Docker 创建虚拟 NIC）就会导致哈希雪崩、授权失效，引发大量售后工单。

#### 多维加盐哈希 + 加权评分机制

客户端采集原始硬件参数后，**不直接明文上传硬件序列号**，而是使用 `HMAC-SHA256(salt = product_code + ":" + factor_name, raw_value)` 脱敏上传，服务端与本地均按权重对比匹配度（总分 100，默认阈值 **≥ 70 分** 判定为同一台设备）：

| 环境类型 | 采集因子 | 权重 | 采集与过滤要点 |
| :--- | :--- | :---: | :--- |
| **物理机 / 桌面端**<br>(`PHYSICAL`) | 主板/BIOS SMBIOS UUID | **35** | Windows `WMI Win32_ComputerSystemProduct` / Linux `/sys/class/dmi/id/product_uuid` / macOS `IOPlatformUUID` |
| | 系统盘物理序列号 | **25** | 读取物理磁盘控制器 Serial（非分区卷标 UUID，重装系统不变） |
| | CPU 特征组合 | **20** | CPU Brand + Family/Model/Stepping + 核心数（不含动态频率） |
| | 物理网卡 MAC 集合 | **20** | **严格过滤** VPN、Docker(`docker0`/`veth*`)、VMware/Hyper-V 虚拟网卡，只要集合交集非空即得 20 分 |
| **云服务器 / 虚拟机**<br>(`VM`) | VM Hypervisor UUID + Cloud Instance ID | **60** | 优先读取 DMI Product UUID 与云厂商 Metadata Instance ID（注意部分云主机迁移后 MAC 会变，降低 MAC 权重） |
| | 主系统盘 UUID + CPU 特征 | **40** | 保证快照克隆后的新实例因 Instance ID 与盘符变更被识别为新设备，防止“镜像克隆白嫖” |
| **容器 / Kubernetes**<br>(`CONTAINER`) | K8s Cluster UID + Namespace + 持久化 PVC/Node 绑定 | **100** | 容器无稳定主板/磁盘硬件，改用挂载宿主机只读 `/etc/machine-id` + K8s `kube-system` Namespace UID 或授权浮动并发模式 |

### 3.6 反时间回拨（Anti-Clock-Rollback）机制

在离线与断网宽限期场景下，用户可能通过修改系统时间回到过去以无限延长试用期或授权期限：

1. **在线优先权威时间**：在线或心跳通信时，客户端仅信任响应签名体内的 `server_time`，若发现 `|local_time - server_time| > 300s`，记录告警并强制以 `server_time` 基准计算剩余寿命。
2. **多锚点高水位时间戳（High-Water Mark, HWM）**：
   - 每次验证通过或程序运行心跳时，更新本地存储的高水位时间戳 `last_seen_ts`。
   - **多点分散持久化**：将 `last_seen_ts` + `HMAC(device_secret, last_seen_ts || lic_id || revision)` 分别写入隐藏文件、系统配置目录/注册表及应用状态库中；若文件被删除或 HMAC 校验被篡改破坏，直接触发 `CLOCK_ROLLBACK_DETECTED` 降级锁定。
   - **OS 单调时钟（Monotonic Clock）辅佐**：运行期间使用 `CLOCK_MONOTONIC` / `QueryPerformanceCounter` 推进经过的秒数，即使运行中把系统壁钟调回昨天，程序内部单调计时仍照常递增。
3. **时间基准下限检查**：

```text
effective_now = max(local_wall_clock, last_seen_ts)
若 local_wall_clock < last_seen_ts - skew_tolerance (如 600s)  --> 判定为疑似时钟回拨攻击
若 local_wall_clock < max(iat, app_build_timestamp)            --> 判定为系统时钟明显早于出厂/发证时间，直接拒绝
```

### 3.7 防逆向与离线换机防赖账

#### 客户端工程防 Patch 建议
- **禁止单点布尔返回值**：不要写 `if (!License.isValid()) exit()`（极易被 IDA/x64dbg 一条 `JMP` 爆破）。应将关键配置（如算法参数表、线程上限、功能路由器指针）直接由解密验证后的 `LicenseContext` 驱动，并在多处关键业务入口异步交叉校验。
- **公钥拆分与完整性校验**：将 32 字节 Ed25519 公钥拆段并与代码常量混合混淆，防止攻击者直接在二进制文件中用十六进制工具搜索替换公钥（Public Key Replacement）。
- **核心逻辑 Native 化**：C#/Java/Python/Node.js 等易反编译语言，强烈建议将验签与指纹逻辑下沉至 Rust 编译的 `.dll/.so/.dylib` 中并开启符号剥离（Strip）与控制流平坦化。

#### 离线换机防赖账机制
1. **标准离线销毁回执（Deactivation Receipt）**：
   - 用户在旧离线设备点击“卸载授权/换机”，SDK 在本地写入带有设备绑定指纹的**不可逆吊销墓碑标记（Tombstone）**（防止旧设备继续使用旧 `.lic`），并生成一段由设备环境哈希与当前 HWM 签名/摘要保护的**解绑回执码（`.receipt`）**。
   - 客户将 `.receipt` 提交给运营/管理后台，后台核销后释放该席位（`current_activations - 1`）并签发新设备 `.lic`。
2. **换机次数熔断（`rehost_limit`）**：
   - 为防极少数客户克隆虚拟机快照后在旧快照上反复“生成假解绑并白嫖”，每个授权设置年度/总换机上限（如 `rehost_limit = 3`）；超限后自动进入**人工审批流**，由商务/技术支持核实后方可特批。

### 3.8 安全威胁模型与防护矩阵

| 威胁场景 | 常见攻击手法 | LicenGuard 平台与 SDK 防护手段 |
| :--- | :--- | :--- |
| **证书内容篡改** | Base64 解码 `.lic` 修改 `exp` 过期时间或 `features` 开关 | RFC 8785 规范化 + Ed25519/SM2 签名校验，改 1 bit 即验签失败 |
| **假冒授权服务器** | 修改 Hosts 指向本地 Mock 服务，返回伪造 HTTP 200 | 客户端生成随机 `nonce`，服务端私钥签名回传 `nonce + server_time`，无私钥无法伪造响应 |
| **抓包重放攻击** | 拦截并重放昨天正常的激活/心跳 HTTP 响应报文 | 每次请求独立 `nonce`；本地保存高水位 `revision` 与 `last_seen_ts`，拒绝旧包 |
| **系统时钟回拨** | 在断网状态下将系统年份调回过去延长使用 | 多锚点 HMAC 保护的 HWM 时间戳 + OS 单调时钟 + `iat`/`build_time` 下限校验 |
| **多机克隆白嫖** | 在线抢占并发激活，或离线克隆虚拟机磁盘镜像 | Redis 分布式锁严格串行化席位扣减；VM 绑定 Cloud Instance ID/UUID；离线限额 + Tombstone |
| **已退款/违约继续使用** | 客户退费后断网逃避吊销，或继续导入旧版 `.lic` | 在线心跳实时下发吊销指令；凭证内置 `revocation_seq` 单调序号防旧证重导；断网受 `grace_period_sec` 封顶限制 |
| **激活码暴力枚举** | 脚本高频猜测碰撞合法的 `license_key` | 高熵 128-bit 随机激活码 + 仅存哈希值 + API 网关 IP/Key 维度滑动窗口限流封禁 |

---

## 4. 核心业务流程设计

### 4.1 在线激活与定期心跳续签流程

```mermaid
sequenceDiagram
    autonumber
    participant Client as "被授权软件 (Client SDK)"
    participant GW as "API Gateway"
    participant Svc as "激活与心跳服务"
    participant Redis as "Redis 7 (锁/缓冲/吊销)"
    participant PG as "PostgreSQL 16"
    participant KMS as "Crypto / KMS"

    Note over Client: 1. 在线激活流程
    Client->>Client: 采集加权硬件指纹 + 生成随机 nonce_1
    Client->>GW: POST /api/v1/client/activate (license_key, fp, nonce_1)
    GW->>Svc: 限流校验通过后转发
    Svc->>Redis: 获取分布式锁 lock:activate:{license_id}
    Svc->>PG: 查询 License 状态、有效期、max_activations 及历史激活
    alt 席位已满或状态异常(吊销/过期)
        Svc-->>Client: 返回明确错误码 (如 SEAT_LIMIT_EXCEEDED) 并签名错误信息
    else 校验通过 (同设备幂等或新占1席位)
        Svc->>PG: 事务内写入/更新 license_activations & current_activations+1
        Svc->>KMS: 使用产品 ACTIVE 私钥签发带 nonce_1 的 Lease 凭证
        KMS-->>Svc: 返回签名凭证 (含 server_time, exp, features, revocation_seq)
        Svc->>Redis: 释放分布式锁 & 更新活跃席位缓存
        Svc-->>Client: 200 OK (Signed Lease + Signature)
        Client->>Client: 验签 -> 比对 nonce_1 -> 更新本地 Lease 与 HWM 时间戳
    end

    Note over Client: 2. 定期心跳续签流程 (如每 1~6 小时)
    Client->>Client: 生成随机 nonce_2
    Client->>GW: POST /api/v1/client/heartbeat (lic_id, activation_id, fp_score_inputs, nonce_2)
    GW->>Svc: 转发心跳请求
    Svc->>Redis: 查吊销缓存与授权策略缓存
    alt 授权已被吊销或该设备被后台强退
        Svc->>KMS: 签发带 nonce_2 的吊销指令响应
        Svc-->>Client: 返回 LIC_REVOKED / DEVICE_DEACTIVATED (带服务端签名)
        Client->>Client: 验签确认指令真实性 -> 清除本地 Lease 并立即锁定功能
    else 状态正常
        Svc->>Redis: 写入心跳缓冲 hash:hb_buffer:{activation_id} (不直接写PG)
        Svc->>KMS: 签发续期后的短周期 Lease (含最新 features/quotas 与 nonce_2)
        Svc-->>Client: 200 OK (Refreshed Signed Lease)
        Client->>Client: 验签刷新本地凭证与 HWM；若网络超时则进入 Grace Period 倒计时
    end
```

### 4.2 纯内网离线签发与证书导入流程

```mermaid
sequenceDiagram
    autonumber
    participant AirApp as "内网软件 (Client SDK)"
    participant AdminUser as "客户实施/商务人员"
    participant Portal as "LicenGuard 管理后台"
    participant Svc as "离线签发服务"
    participant KMS as "Crypto / KMS"
    participant PG as "PostgreSQL 16"

    AirApp->>AirApp: 采集多维加权硬件指纹因子 + 产品/版本信息
    AirApp-->>AdminUser: 导出结构化机器请求文件 (machine.req)
    AdminUser->>Portal: 上传 machine.req 并选择客户与授权策略(或关联已有订单)
    Portal->>Svc: 提交离线签发申请
    alt 需要审批 (如超额/高权限/超长有效期)
        Svc->>PG: 生成 approval_requests 记录 (PENDING)
        Note over Portal,Svc: 主管/商务在后台审批通过
    end
    Svc->>PG: 创建/更新 licenses 与 license_artifacts 快照 (revision+1)
    Svc->>KMS: 对 RFC 8785 规范化载荷执行 Ed25519/SM2 离线签名
    KMS-->>Svc: 返回签名证书载荷
    Svc-->>Portal: 生成标准 .lic 文件及可复制 PEM 文本
    Portal-->>AdminUser: 下载 xxx.lic 交付内网
    AdminUser->>AirApp: 导入 .lic 文件
    AirApp->>AirApp: 1.内置公钥验签 -> 2.校验时间与 HWM 防回拨 -> 3.指纹加权匹配(>=70分) -> 4.激活运行
```

### 4.3 授权生命周期状态机

```mermaid
stateDiagram-v2
    [*] --> DRAFT: 创建授权草稿
    DRAFT --> PENDING_APPROVAL: 提交审批 (高风险/离线特批)
    DRAFT --> ISSUED: 自动审批通过 / 直接制证
    PENDING_APPROVAL --> ISSUED: 审批通过
    PENDING_APPROVAL --> DRAFT: 审批驳回修改

    ISSUED --> ACTIVE: 首次在线激活 / 离线证书首次导入
    ISSUED --> REVOKED: 发证作废/客户退单

    ACTIVE --> ACTIVE: 续期 / 升降配 (生成新 revision 快照)
    ACTIVE --> SUSPENDED: 欠费冻结 / 异常风控暂停
    SUSPENDED --> ACTIVE: 解除冻结恢复使用
    SUSPENDED --> REVOKED: 确认违约永久吊销

    ACTIVE --> EXPIRED: 到达 exp 截止时间
    EXPIRED --> ACTIVE: 客户续费延期 (更新 exp 与 revision)
    ACTIVE --> REVOKED: 客户退款 / 恶意破解吊销

    REVOKED --> [*]: 终态 (不可恢复，进入 revocation_entries)
```

---

## 5. 核心领域模型与数据库设计（PostgreSQL 16）

### 5.1 核心实体关系图（ER Diagram）

```mermaid
erDiagram
    PRODUCTS ||--o{ PRODUCT_KEYS : "拥有多个轮换密钥"
    PRODUCTS ||--o{ PRODUCT_FEATURES : "定义功能与配额字典"
    PRODUCTS ||--o{ LICENSE_POLICIES : "配置套餐策略模板"
    PRODUCTS ||--o{ LICENSES : "签发授权"
    CUSTOMERS ||--o{ LICENSES : "购买/持有"
    LICENSE_POLICIES ||--o{ LICENSES : "可选模板衍生"
    LICENSES ||--o{ LICENSE_ACTIVATIONS : "绑定激活席位"
    LICENSES ||--o{ LICENSE_ARTIFACTS : "产生不可变签发快照"
    LICENSES ||--o{ APPROVAL_REQUESTS : "触发变更/发证审批"
    LICENSES ||--o| REVOCATION_ENTRIES : "吊销写入黑名单"

    PRODUCTS {
        uuid id PK
        varchar code UK
        varchar name
        varchar status
    }
    PRODUCT_KEYS {
        uuid id PK
        uuid product_id FK
        varchar kid UK
        varchar algorithm
        text public_key_pem
        varchar status
    }
    CUSTOMERS {
        uuid id PK
        varchar code UK
        varchar name
        varchar contact_email
    }
    LICENSES {
        uuid id PK
        varchar license_key_hash UK
        varchar license_key_prefix
        uuid product_id FK
        uuid customer_id FK
        varchar mode
        varchar status
        int max_activations
        int current_activations
        int revision
        int version
    }
    LICENSE_ACTIVATIONS {
        uuid id PK
        uuid license_id FK
        varchar device_fingerprint_hash
        jsonb fp_factors_json
        varchar status
        timestamptz last_heartbeat_at
    }
    LICENSE_ARTIFACTS {
        uuid id PK
        uuid license_id FK
        int revision
        varchar kid
        text signed_payload
    }
```

### 5.2 完整 PostgreSQL 16 DDL 脚本

以下 DDL 可直接用于初始化迁移脚本（建议使用 `golang-migrate` 或 `Flyway` 管理）：

```sql
-- 启用 UUID 与加密扩展
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. 产品定义表
CREATE TABLE products (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code            VARCHAR(64) NOT NULL UNIQUE,          -- 产品唯一编码，如 DATAV-PRO
    name            VARCHAR(128) NOT NULL,
    description     TEXT,
    default_alg     VARCHAR(32) NOT NULL DEFAULT 'Ed25519',
    status          VARCHAR(24) NOT NULL DEFAULT 'ACTIVE', -- ACTIVE / ARCHIVED
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. 产品签名密钥元数据表（私钥由 KMS/Vault 托管或信封加密，此表仅存元数据与公钥）
CREATE TABLE product_keys (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id          UUID NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    kid                 VARCHAR(64) NOT NULL UNIQUE,      -- 如 key_datav_2026_01
    algorithm           VARCHAR(32) NOT NULL,             -- Ed25519 / RSA-PSS-2048 / SM2-SM3
    public_key_pem      TEXT NOT NULL,                    -- 公钥 PEM 或 Base64
    kms_key_ref         VARCHAR(256) NOT NULL,            -- KMS/Vault Key URI 或加密后的密钥密文引用
    status              VARCHAR(24) NOT NULL DEFAULT 'ACTIVE', -- ACTIVE / VERIFY_ONLY / REVOKED
    activated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_product_keys_prod_status ON product_keys(product_id, status);

-- 3. 产品功能模块与配额定义目录表
CREATE TABLE product_features (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id      UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    feature_key     VARCHAR(64) NOT NULL,                 -- 如 ai_copilot / max_users
    display_name    VARCHAR(128) NOT NULL,
    value_type      VARCHAR(24) NOT NULL,                 -- BOOLEAN(Feature) / INTEGER(Quota)
    default_value   JSONB NOT NULL,                       -- 如 true 或 100
    description     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (product_id, feature_key)
);

-- 4. 授权策略/套餐模板表
CREATE TABLE license_policies (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id          UUID NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    code                VARCHAR(64) NOT NULL,
    name                VARCHAR(128) NOT NULL,
    edition             VARCHAR(64) NOT NULL,             -- STANDARD / PRO / ENTERPRISE
    default_mode        VARCHAR(24) NOT NULL DEFAULT 'HYBRID', -- ONLINE / HYBRID / OFFLINE
    duration_days       INT,                              -- NULL 表示永久
    maintenance_days    INT,                              -- 维保期天数
    grace_period_sec    INT NOT NULL DEFAULT 604800,      -- 默认 7 天宽限期
    max_activations     INT NOT NULL DEFAULT 1,
    rehost_limit        INT NOT NULL DEFAULT 3,
    fp_threshold        INT NOT NULL DEFAULT 70,
    features_template   JSONB NOT NULL DEFAULT '{}'::jsonb,
    quotas_template     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (product_id, code)
);

-- 5. 客户信息表
CREATE TABLE customers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code            VARCHAR(64) NOT NULL UNIQUE,          -- 客户编码 / CRM ID
    name            VARCHAR(256) NOT NULL,
    contact_name    VARCHAR(128),
    contact_email   VARCHAR(256),
    contact_phone   VARCHAR(64),
    tags            JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_customers_name ON customers(name);

-- 6. 核心授权主表
CREATE TABLE licenses (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lic_no                  VARCHAR(64) NOT NULL UNIQUE,  -- 业务可读单号，如 LIC-20261218-0001
    license_key_hash        VARCHAR(128) NOT NULL UNIQUE, -- 激活码 SHA-256 哈希（不存明文激活码）
    license_key_prefix      VARCHAR(16) NOT NULL,         -- 前缀展示用，如 LGPRO-8A2F-****
    product_id              UUID NOT NULL REFERENCES products(id),
    customer_id             UUID NOT NULL REFERENCES customers(id),
    policy_id               UUID REFERENCES license_policies(id),
    edition                 VARCHAR(64) NOT NULL,
    mode                    VARCHAR(24) NOT NULL,         -- ONLINE / HYBRID / OFFLINE
    status                  VARCHAR(24) NOT NULL,         -- DRAFT / PENDING_APPROVAL / ISSUED / ACTIVE / SUSPENDED / EXPIRED / REVOKED
    issued_at               TIMESTAMPTZ,
    not_before_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ,                  -- NULL 表示永久授权
    maintenance_until       TIMESTAMPTZ,                  -- 允许升级的软件构建截止时间
    grace_period_sec        INT NOT NULL DEFAULT 604800,
    max_activations         INT NOT NULL DEFAULT 1,       -- 最大允许并发/绑定设备席位
    current_activations     INT NOT NULL DEFAULT 0,       -- 当前已占用席位
    rehost_limit            INT NOT NULL DEFAULT 3,       -- 允许换机次数上限
    rehost_count            INT NOT NULL DEFAULT 0,       -- 已使用换机次数
    features_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    quotas_json             JSONB NOT NULL DEFAULT '{}'::jsonb,
    binding_config_json     JSONB NOT NULL DEFAULT '{}'::jsonb, -- 指纹算法、环境类型、阈值等
    revision                INT NOT NULL DEFAULT 1,       -- 证书修订版本号，每次变更/续期+1
    version                 INT NOT NULL DEFAULT 1,       -- 数据库乐观锁版本号
    remark                  TEXT,
    created_by              UUID,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_activations_non_neg CHECK (current_activations >= 0 AND current_activations <= max_activations)
);
CREATE INDEX idx_licenses_customer_prod ON licenses(customer_id, product_id);
CREATE INDEX idx_licenses_status_exp ON licenses(status, expires_at);
CREATE INDEX idx_licenses_features_gin ON licenses USING GIN (features_json);

-- 7. 设备绑定与激活心跳表
CREATE TABLE license_activations (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    license_id              UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    device_fingerprint_hash VARCHAR(128) NOT NULL,        -- 综合锚点设备哈希
    fp_factors_json         JSONB NOT NULL,               -- 加盐后的各硬件维度因子（用于加权容错比对）
    hostname                VARCHAR(256),
    os_info                 VARCHAR(128),
    app_version             VARCHAR(64),
    sdk_version             VARCHAR(32),
    last_ip                 INET,
    status                  VARCHAR(24) NOT NULL DEFAULT 'ACTIVE', -- ACTIVE / DEACTIVATED / FORCE_REVOKED
    activated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_heartbeat_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deactivated_at          TIMESTAMPTZ,
    deactivation_receipt    TEXT                          -- 离线换机时留存的销毁回执
);
CREATE INDEX idx_activations_license_status ON license_activations(license_id, status);
CREATE UNIQUE INDEX uk_active_device_per_license
    ON license_activations(license_id, device_fingerprint_hash)
    WHERE status = 'ACTIVE';

-- 8. 不可变签发产物历史快照表
CREATE TABLE license_artifacts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    license_id      UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    revision        INT NOT NULL,
    artifact_type   VARCHAR(24) NOT NULL,                 -- OFFLINE_CERT / ONLINE_LEASE
    kid             VARCHAR(64) NOT NULL,
    algorithm       VARCHAR(32) NOT NULL,
    payload_json    JSONB NOT NULL,                       -- 明文结构化快照（便于后台溯源展示）
    signed_token    TEXT NOT NULL,                        -- 最终签名字符串 LG1.xxx.yyy
    payload_sha256  VARCHAR(64) NOT NULL,
    issued_by       UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (license_id, revision, payload_sha256)
);
CREATE INDEX idx_artifacts_license_rev ON license_artifacts(license_id, revision DESC);

-- 9. 审批流请求表（发证、超期/大额度变更、超额换机）
CREATE TABLE approval_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_type    VARCHAR(32) NOT NULL,                 -- ISSUE_LICENSE / EXTEND_QUOTA / OFFLINE_REHOST / REVOKE
    license_id      UUID REFERENCES licenses(id),
    applicant_id    UUID NOT NULL,
    approver_id     UUID,
    status          VARCHAR(24) NOT NULL DEFAULT 'PENDING', -- PENDING / APPROVED / REJECTED / CANCELLED
    request_payload JSONB NOT NULL,
    reason          TEXT,
    decision_note   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at      TIMESTAMPTZ
);
CREATE INDEX idx_approval_status_created ON approval_requests(status, created_at DESC);

-- 10. 吊销黑名单与增量序列号表
CREATE SEQUENCE seq_revocation_global START 1;

CREATE TABLE revocation_entries (
    revocation_seq  BIGINT PRIMARY KEY DEFAULT nextval('seq_revocation_global'),
    license_id      UUID NOT NULL UNIQUE REFERENCES licenses(id),
    activation_id   UUID REFERENCES license_activations(id),
    reason          VARCHAR(256) NOT NULL,
    revoked_by      UUID NOT NULL,
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. 全链路审计日志表（按月范围分区，防止单表膨胀）
CREATE TABLE audit_logs (
    id              BIGSERIAL,
    event_time      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_type      VARCHAR(24) NOT NULL,                 -- ADMIN_USER / CLIENT_SDK / SYSTEM
    actor_id        VARCHAR(128) NOT NULL,
    action          VARCHAR(64) NOT NULL,                 -- e.g. LICENSE_ISSUED, KEY_ROTATED, HEARTBEAT_ANOMALY
    resource_type   VARCHAR(32) NOT NULL,
    resource_id     VARCHAR(128) NOT NULL,
    client_ip       INET,
    trace_id        VARCHAR(64),
    before_state    JSONB,
    after_state     JSONB,
    entry_hash      VARCHAR(64) NOT NULL,                 -- 可选链式防篡改摘要
    PRIMARY KEY (id, event_time)
) PARTITION BY RANGE (event_time);

-- 示例初始分区（实际运维按月自动滚动创建）
CREATE TABLE audit_logs_2026_12 PARTITION OF audit_logs
    FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
CREATE INDEX idx_audit_logs_res ON audit_logs(resource_type, resource_id, event_time DESC);

-- 12. 后台管理 RBAC 简表
CREATE TABLE sys_roles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code            VARCHAR(32) NOT NULL UNIQUE,          -- SUPER_ADMIN / OPS_ISSUER / APPROVER / AUDITOR
    name            VARCHAR(64) NOT NULL,
    permissions     JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE sys_users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(64) NOT NULL UNIQUE,
    email           VARCHAR(256) NOT NULL UNIQUE,
    password_hash   VARCHAR(256) NOT NULL,
    role_id         UUID NOT NULL REFERENCES sys_roles(id),
    status          VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 5.3 Redis 7 Key 设计规范

| Key 模式 | 数据结构 | TTL / 策略 | 用途说明 |
| :--- | :--- | :--- | :--- |
| `lg:lock:activate:{license_id}` | String (Token) | 10s (Redlock/SET NX PX) | 防止高并发激活同一 License 时发生席位超发 |
| `lg:rl:client:{ip}` / `lg:rl:key:{key_prefix}` | ZSet / Lua | 60s 滑动窗口 | 防止暴力枚举激活码与恶意高频心跳 DDoS |
| `lg:cache:lic:{license_id}` | Hash / String | 5m（变更时主动失效） | 缓存授权状态与策略，加速心跳接口只读校验 |
| `lg:hb:buffer` | Hash (`act_id -> ts\|ip\|ver`) | 常驻，Worker 每 30s 消费清空 | 聚合并批量更新 PG 中 `last_heartbeat_at`，消除写放大 |
| `lg:revoked:set` & `lg:revoked:seq` | Set / String | 常驻（全量预热+实时追加） | O(1) 毫秒级判断授权或设备是否已吊销 |

---

## 6. 核心 API 契约设计

### 6.1 客户端开放接口（`/api/v1/client/*`）

所有客户端接口均无需运营登录态，通过 **激活码 / 凭证 ID + 签名响应信封** 保证安全。

#### 1. `POST /api/v1/client/activate`（在线激活）

**请求示例：**
```json
{
  "license_key": "LGPRO-8A2F-9C1D-4E7B-0F3A",
  "product_code": "DATAV-PRO",
  "app_version": "2.4.1",
  "sdk_version": "1.0.0",
  "nonce": "f9a1c3e58b2d4a7091c2e3f4a5b6c7d8",
  "device": {
    "hostname": "prod-node-01",
    "os": "linux/amd64",
    "env": "PHYSICAL",
    "fp_algorithm": "V2_WEIGHTED",
    "fp_factors": {
      "board_uuid": "sha256:9f86d081...",
      "disk_serial": "sha256:4b227777...",
      "cpu_sig": "sha256:e3b0c442...",
      "mac_set": ["sha256:2c26b46b..."]
    }
  }
}
```

**成功响应（签名信封）：**
```json
{
  "code": "OK",
  "server_time": 1797600120,
  "nonce": "f9a1c3e58b2d4a7091c2e3f4a5b6c7d8",
  "data": {
    "lic_id": "lic_01JFC8Z9X2M4N6P8Q0R2S4T6V8",
    "activation_id": "act_01JFC9A1B2C3D4E5F6",
    "signed_lease": "LG1.eyJhbGciOiJFZDI1NTE5Ii... .8s9xK2p...vQ9aA",
    "next_heartbeat_sec": 21600
  },
  "envelope_alg": "Ed25519",
  "envelope_kid": "key_datav_2026_01",
  "envelope_sig": "BASE64URL_SIG_OVER_CANONICAL_RESPONSE"
}
```

#### 2. `POST /api/v1/client/heartbeat`（心跳保活与 Lease 续期）
- **输入**：`lic_id`, `activation_id`, `revision`, `app_version`, `nonce`, `fp_factors`（用于服务端评估硬件变动漂移度）。
- **输出**：带 `nonce` 签名的响应信封；若未过期/未吊销，下发最新的 `signed_lease`（自动同步运营后台刚调整的 `features`/`quotas` 或新 `exp`）；若发现已吊销/强退，返回签名错误指令驱动客户端立即锁定。

#### 3. `POST /api/v1/client/deactivate`（在线解绑/释放席位）
- **输入**：`lic_id`, `activation_id`, `fp_factors`, `nonce`。
- **输出**：释放该设备占用的席位（`current_activations - 1`），若属于换机动作同时计入 `rehost_count` 检查；返回服务端签名确认包，客户端收到后删除本地 Lease。

#### 4. `POST /api/v1/client/validate`（一次性轻量校验 / 离线回执核销辅助）
- 用于纯 SaaS/API 网关调用或校验激活码预检状态，同样遵守签名信封规范。

#### 统一业务错误码表

| 错误码 | HTTP 状态 | 含义与客户端 SDK 处置建议 |
| :--- | :---: | :--- |
| `LIC_NOT_FOUND` | 404 | 激活码不存在或输入错误，提示用户核对 |
| `LIC_EXPIRED` | 403 | 授权已过 `exp` 有效期，锁定高阶/全部业务功能并引导续费 |
| `LIC_MAINTENANCE_EXPIRED` | 403 | 软件版本构建时间晚于 `maintenance_until`，提示降级版本或续签维保 |
| `LIC_REVOKED` | 403 | 授权已被后台吊销，立即清除本地凭证并锁定 |
| `LIC_SUSPENDED` | 403 | 授权被临时冻结（如欠费/风控拦截），锁定并联系商务 |
| `SEAT_LIMIT_EXCEEDED` | 409 | 激活席位已达 `max_activations` 上限，引导释放旧设备或增购席位 |
| `REHOST_LIMIT_EXCEEDED` | 409 | 换机次数耗尽，引导在后台提交换机审批 |
| `FINGERPRINT_MISMATCH` | 403 | 硬件指纹加权匹配低于阈值（如 `< 70` 分），疑似拷贝证书到其他机器 |
| `CLOCK_ROLLBACK_DETECTED` | 403 | 检测到系统时间回拨或 HWM 存储被篡改，锁定离线运行并要求联网校准 |
| `NONCE_REPLAY_OR_SIG_INVALID` | 401 | 响应签名无效或 `nonce` 不匹配，疑似遭遇中间人/假服务器劫持 |

### 6.2 管理端接口（`/api/v1/admin/*`）

均需携带 OIDC/JWT 令牌并经过 RBAC 权限校验：

- **产品与密钥**：
  - `GET/POST/PUT /api/v1/admin/products`
  - `GET/POST /api/v1/admin/products/{id}/features`（维护功能与配额字典）
  - `GET/POST /api/v1/admin/products/{id}/keys`（查看密钥环）
  - `POST /api/v1/admin/products/{id}/keys/rotate`（一键轮换生成新 `ACTIVE` 密钥并将旧密钥置为 `VERIFY_ONLY`）
- **策略与客户**：
  - `GET/POST/PUT /api/v1/admin/policies`
  - `GET/POST/PUT /api/v1/admin/customers`
- **授权与离线签发**：
  - `GET/POST /api/v1/admin/licenses`（创建草稿或直接制证）
  - `POST /api/v1/admin/licenses/{id}/renew`（续期/延长维保，生成新 `revision`）
  - `POST /api/v1/admin/licenses/{id}/entitlements`（动态变更功能开关与配额）
  - `POST /api/v1/admin/licenses/{id}/suspend` & `/resume` & `/revoke`
  - `POST /api/v1/admin/licenses/offline-issue`（解析上传的 `machine.req` 并签发下载 `.lic`）
  - `POST /api/v1/admin/licenses/{id}/rehost-verify`（上传核销客户离线解绑 `.receipt` 回执并释放席位）
- **设备席位与审批风控**：
  - `GET /api/v1/admin/licenses/{id}/activations`
  - `POST /api/v1/admin/activations/{actId}/force-revoke`（强制踢下线）
  - `GET/POST /api/v1/admin/approvals/{id}/approve|reject`
  - `GET /api/v1/admin/audit-logs` & `GET /api/v1/admin/dashboard/metrics`

---

## 7. 客户端验签 SDK 架构设计

### 7.1 6 步统一验证管线（Verification Pipeline）

无论是在线获取的 `signed_lease` 还是离线导入的 `.lic` 文件，SDK 内部均严格执行同一条不可跳过的验证管线：

```text
[Step 1] 格式解析与版本检查 ──▶ 解析 LG1.<Payload>.<Sig>，校验 schema_version 与产品 code/version
[Step 2] 公钥查表与密码验签 ──▶ 按 kid 从内置 Keyring 取公钥，JCS 规范化字节流后执行 Ed25519/SM2 验签
[Step 3] 吊销与修订号检查   ──▶ 校验本地 revocation_seq 黑名单与 revision 单调性（防旧证覆盖新证）
[Step 4] 时间与反回拨校验   ──▶ 校验 nbf/exp/maintenance_until/grace_period，联合 HWM 与单调时钟防回拨
[Step 5] 硬件指纹加权匹配   ──▶ 采集本机加盐硬件因子，按算法权重计算匹配得分，校验 score >= fp_threshold
[Step 6] 加载只读上下文     ──▶ 原子切换内存中不可变 LicenseContext，更新 HWM 锚点并启动后台心跳协程
```

### 7.2 统一 SDK 接口定义（伪代码契约）

```go
// Init 初始化 SDK（加载内置产品公钥环、产品编码、当前软件构建时间、HWM 存储路径）
Init(config SdkConfig) error

// ActivateOnline 使用激活码联网激活，自动采集指纹并保存签名 Lease
ActivateOnline(licenseKey string) (LicenseContext, error)

// ExportMachineRequest 离线环境导出加密/规范化的机器指纹请求文件 (.req)
ExportMachineRequest(outputPath string) error

// ImportOfflineLicense 离线导入管理员签发的 .lic 文件并立即执行 6 步校验
ImportOfflineLicense(licFileOrPem string) (LicenseContext, error)

// Deactivate 解绑当前设备；离线模式下写入不可逆 Tombstone 并输出 .receipt 解绑回执
Deactivate() (DeactivationReceipt, error)

// HasFeature 查询某功能模块开关是否启用（如 "ai_copilot"）
HasFeature(featureKey string) bool

// GetQuota 获取某配额上限值（如 "max_users" -> 200）
GetQuota(quotaKey string) (int64, bool)

// CheckQuota 快捷校验当前业务用量是否超出授权配额
CheckQuota(quotaKey string, currentUsage int64) error

// GetStatus 返回完整只读授权状态（模式、剩余天数、是否处于宽限期、维保状态等）
GetStatus() LicenseStatus
```

### 7.3 多语言交付与一致性保障策略

- **核心统一策略（Rust Core + C ABI FFI）**：
  - 核心密码学验签、RFC 8785 Canonical JSON、硬件因子采集与权重计算、HWM 防回拨存储全部使用 **Rust** 编写为一个共享核心库 `liblicenguard_core`。
  - 通过标准 C ABI（`cbindgen` 生成头文件）对外暴露极简指针/JSON 接口，快速封装出 **C/C++、Go (cgo)、Python (ctypes/PyO3)、C# (P/Invoke)、Node.js (N-API)** SDK。
  - **例外场景**：纯浏览器/纯 Java (无 JNI 权限) 或受限沙箱环境，可提供对应语言原生实现的轻量 SDK。
- **跨语言标准测试向量（Test Vectors）**：
  - 仓库内置 `/sdk/test-vectors/*.json`，包含标准 Payload、预期 JCS 字节串、Ed25519/SM2 密钥对、合法签名、篡改签名、边界硬件评分用例及时间回拨用例。所有语言 SDK 必须 100% 通过同一套 Test Vectors 的 CI 回归测试，确保端云逻辑零偏差。

---

## 8. 管理后台核心功能规划

1. **运营仪表盘（Dashboard）**
   - 授权总量与状态分布（活跃 / 即将到期 30 天内 / 宽限告警 / 吊销）、近 30 天激活与在线设备趋势图、风控拦截统计。
2. **产品与策略中心**
   - 产品管理、功能开关与配额字典定义；可视化套餐策略模板（Policy）配置；签名密钥管理界面（查看 `kid` 状态、一键安全轮换及历史公钥导出用于发版嵌入）。
3. **客户与发证中心**
   - 客户档案管理；支持基于策略模板快速签发在线激活码，支持上传 `.req` 解析设备指纹摘要后签发下载 `.lic` 证书；查看单张授权的历史 `revision` 产物快照与在线/离线变更轨迹。
4. **设备席位管理**
   - 查看每张授权下所有绑定设备的 Hostname、OS、软件版本、最近心跳时间、IP 及加权硬件因子对比详情；支持一键“强制踢下线”及核销离线换机 `.receipt` 回执。
5. **审批流与异常风控中心**
   - 审批待办工作台（超长有效期发证、超额配额调整、超限换机特批）。
   - **自动化风控规则**：同码短时多 IP 异常频繁激活告警、频繁硬件因子漂移预警、高频无效激活码暴力枚举自动封禁；支持配置到期前 **30 / 7 / 1 天** 邮件与企业微信/钉钉/飞书 Webhook 自动通知。

---

## 9. 高可用、性能与运维部署设计

### 9.1 万级节点心跳写放大治理

若 50,000 台客户端每小时心跳一次，直接 `UPDATE license_activations SET last_heartbeat_at = NOW()` 会产生大量随机磁盘写与行锁竞争。平台采用**读写分离缓冲架构**：

1. **校验读缓存**：心跳到达时优先从 Redis `lg:cache:lic:{id}` 校验授权是否过期、是否命中 `lg:revoked:set`，无须每次穿透到 PG。
2. **心跳写缓冲**：将本次心跳元数据写入 Redis Hash `lg:hb:buffer`（以 `activation_id` 为 field，覆盖写最新时间戳与 IP，内存天然去重）。
3. **异步批量落库**：后台定时 Worker 每 **30~60 秒** 原子拉取（`HGETALL` + 事务重置或 Lua 分片 POP）最多 2,000 条记录，通过 PostgreSQL `UPDATE ... FROM (VALUES ...)` 批量单事务刷盘，将数据库写 QPS 降低 **95% 以上**。

### 9.2 并发席位扣减防超发

- 在线激活涉及 `current_activations + 1 <= max_activations` 的强一致性校验，禁止仅靠应用层先查后写：
  1. **外层分布式锁**：针对同一 `license_id` 获取 Redis 锁 `lg:lock:activate:{license_id}`，将同一授权的并发激活串行化。
  2. **内层数据库兜底**：PostgreSQL 事务内使用 `UPDATE licenses SET current_activations = current_activations + 1, version = version + 1 WHERE id = $1 AND current_activations < max_activations AND version = $2` 并配合表级 `CHECK` 约束，实现双保险零超发。

### 9.3 部署拓扑建议

- **中小规模 / 私有化交付（Docker Compose）**：
  - Nginx（TLS 1.3）+ Go/Java 应用容器（2 副本）+ PostgreSQL 16 + Redis 7 + 本地信封加密主密钥（环境变量/Docker Secret 注入）。
- **中大型高可用生产环境（Kubernetes）**：
  - Ingress Controller（WAF + 限流）→ Deployment（HPA 自动扩缩容 API 服务 + 独立的心跳落库 Worker）→ HashiCorp Vault / Cloud KMS（通过 IAM/OIDC 鉴权调用签名，私钥不出 KMS）→ PostgreSQL HA（主从流复制 + 自动故障转移）+ Redis Sentinel 集群。

---

## 10. 分期实施路线图与目录结构规划

### 10.1 三期演进路线图

| 阶段 | 目标定位 | 核心交付内容 |
| :--- | :--- | :--- |
| **Phase 1: MVP 闭环** | 跑通端到端混合模式核心链路 | 产品与密钥管理（Ed25519 + 信封加密）、客户与发证 CRUD、在线激活/心跳/解绑接口、离线 `.req` 导入与 `.lic` 签发、基础管理后台、首个目标语言客户端 SDK（含 6 步管线与 Test Vectors） |
| **Phase 2: 安全加固与风控审批** | 达到企业商用级抗破解与管控能力 | 密钥无感轮换机制、硬件指纹多维加权容错与云/容器适配、HWM 多锚点反时间回拨、离线换机 `.receipt` 核销与 `rehost_limit`、审批流、Redis 心跳缓冲批量落库、风控告警与到期通知 |
| **Phase 3: 生态与合规扩展** | 满足大规模多平台与政企信创 | 对接 Cloud KMS / Vault Transit、国密 `SM2/SM3/SM4` 插件化支持、Rust Core + 多语言 FFI SDK 全家桶、客户自助门户（Customer Portal）、对接外部 CRM/计费系统 Webhook |

### 10.2 建议 Monorepo 工程目录结构

```text
AuthorizationManage/
├── docs/
│   ├── architecture-design.md        # 本文档：总体架构与安全设计
│   └── openapi/                      # OpenAPI 3.1 接口契约规范
├── server/                           # 核心授权服务端 (Go / Spring Boot)
│   ├── cmd/api/                      # HTTP API 服务入口
│   ├── cmd/worker/                   # 心跳异步刷盘与通知 Worker 入口
│   ├── internal/
│   │   ├── crypto/                   # CryptoProvider (Ed25519 / KMS / SM2)
│   │   ├── domain/                   # 领域模型与状态机
│   │   ├── service/                  # 激活、离线签发、审批、风控业务服务
│   │   ├── repository/               # PostgreSQL 与 Redis 数据访问层
│   │   └── handler/                  # /client/* 与 /admin/* 路由控制器
│   └── migrations/                   # PostgreSQL SQL 迁移脚本
├── web/                              # 管理后台前端 (Vue 3 / React + TypeScript)
├── sdk/                              # 客户端验签 SDK 集合
│   ├── test-vectors/                 # 跨语言标准加密与验证测试向量
│   ├── core-rust/                    # Rust 统一核心库 + C ABI FFI
│   └── bindings/                     # 各业务语言封装 (go / java / python / cpp / csharp)
└── deploy/
    ├── docker-compose.yml            # 本地与单机私有化一键部署
    └── helm/                         # K8s 生产高可用 Helm Chart
```
