# LicenGuard 企业级软件授权管理平台

支持 **在线激活 / 心跳续期 + 内网离线证书导入** 混合模式的软件授权管理平台。

## 技术栈

- **服务端**：Go + Gin (`server/`)，默认 Ed25519 非对称签名 + AES-256-GCM 私钥信封加密，支持零依赖内存/快照模式与生产级 PostgreSQL 16 + Redis 7。
- **管理后台**：React 18 + TypeScript + Ant Design 5 (`web/`)。
- **首个客户端 SDK**：C# / .NET 10 (`sdk/csharp/`)，使用 BouncyCastle 纯托管 Ed25519 实现完整的 6 步验证管线、硬件指纹加权容错、高水位反时间回拨与离线换机 Tombstone。
- **架构设计文档**：[`docs/architecture-design.md`](docs/architecture-design.md)

## 快速启动（本地零依赖验证）

### 1. 启动 Go 授权服务端

```powershell
cd d:\AuthorizationManage\server
$env:STORAGE_DRIVER = "memory"
$env:DATA_FILE = "d:\AuthorizationManage\server\data\snapshot.json"
go run ./cmd/api
# 服务监听 :8080，默认管理员：admin / Admin@123456
```

### 2. 运行 C# SDK 单元测试与 E2E 联调

```powershell
cd d:\AuthorizationManage\sdk\csharp
dotnet test
dotnet run --project samples/LicenGuard.Demo -- --server http://127.0.0.1:8080
```

### 3. 启动 React 管理后台（需 Node.js 20+）

```powershell
cd d:\AuthorizationManage\web
npm install
npm run dev
# 浏览器访问 http://localhost:5173
```

### 4. Docker Compose 生产级部署（PostgreSQL 16 + Redis 7）

```powershell
cd d:\AuthorizationManage\deploy
docker compose up -d --build
```
