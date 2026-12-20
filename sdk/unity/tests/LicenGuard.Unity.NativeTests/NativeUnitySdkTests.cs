using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LicenGuard.Unity;
using LicenGuard.Unity.Json;
using LicenGuard.Unity.UI;
using Xunit;

namespace LicenGuard.Unity.NativeTests;

public sealed class NativeUnitySdkTests : IDisposable
{
    private readonly string _tempDir;

    public NativeUnitySdkTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "lg_unity_native_tests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup issues
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "sdk", "test-vectors", "ed25519-v1.json")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repository root");
    }

    private static Dictionary<string, object> LoadVectorObject()
    {
        var path = Path.Combine(FindRepoRoot(), "sdk", "test-vectors", "ed25519-v1.json");
        return SimpleJson.ParseObject(File.ReadAllText(path, Encoding.UTF8));
    }

    private static byte[] SealBlobMatchingDevDefaultSecret(string productCode, string featureKey, string context, byte[] plaintext)
    {
        // Matches default dev secret in build.rs when LICENGUARD_EMBED_APP_SECRET is unset
        var appSecret = Encoding.UTF8.GetBytes("licenguard-native-seal-secret-v1");
        var upperProd = productCode.Trim().ToUpperInvariant();
        var msg = Encoding.UTF8.GetBytes($"lg.seal.v1|{upperProd}|{featureKey}|{context}");
        var key = HMACSHA256.HashData(appSecret, msg);
        var aad = Encoding.UTF8.GetBytes($"{upperProd}|{featureKey}|{context}");

        var nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(nonce, plaintext, cipher, tag, aad);
        }

        var blob = new byte[4 + 12 + cipher.Length + tag.Length];
        Encoding.ASCII.GetBytes("LGS1").CopyTo(blob, 0);
        nonce.CopyTo(blob, 4);
        cipher.CopyTo(blob, 16);
        tag.CopyTo(blob, 16 + cipher.Length);
        return blob;
    }

    [Fact]
    public void SimpleJson_HandlesUnicodeEscapesAndComplexObjects()
    {
        var sample = "{\"customer\":\"\\u67d0\\u80fd\\u6e90\\u79d1\\u6280\\u6709\\u9650\\u516c\\u53f8\",\"ok\":true,\"count\":42,\"ratio\":3.5,\"items\":[1,2,\"中文\"],\"empty\":null}";
        var obj = SimpleJson.ParseObject(sample);
        Assert.Equal("某能源科技有限公司", SimpleJson.GetString(obj, "customer"));
        Assert.True(SimpleJson.GetBool(obj, "ok"));
        Assert.Equal(42L, SimpleJson.GetInt64(obj, "count"));
        Assert.Null(obj["empty"]);
        var items = SimpleJson.GetArray(obj, "items");
        Assert.Equal(3, items.Count);
        Assert.Equal("中文", items[2]);

        var reserialized = SimpleJson.Serialize(obj);
        var roundtrip = SimpleJson.ParseObject(reserialized);
        Assert.Equal("某能源科技有限公司", SimpleJson.GetString(roundtrip, "customer"));
    }

    [Fact]
    public void NativePInvoke_CrossLanguageVector_MatchesGoAndCSharp()
    {
        Assert.Equal("1.0.0", LicenGuardNativeClient.GetNativeVersion());

        var vec = LoadVectorObject();
        var productCode = SimpleJson.GetString(vec, "product_code");
        var kid = SimpleJson.GetString(vec, "kid");
        var pubRaw = SimpleJson.GetString(vec, "public_key_raw_b64");
        var pubPem = SimpleJson.GetString(vec, "public_key_pem");
        var factorInputs = SimpleJson.GetObject(vec, "factor_inputs");
        var expectedHashes = SimpleJson.GetObject(vec, "expected_factor_hashes");

        foreach (var kv in factorInputs)
        {
            var got = LicenGuardNativeClient.ComputeFactorHash(productCode, kv.Key, Convert.ToString(kv.Value));
            Assert.Equal(SimpleJson.GetString(expectedHashes, kv.Key), got);
        }

        var krRaw = new Dictionary<string, string> { [kid] = pubRaw };
        var krPem = new Dictionary<string, string> { [kid] = pubPem };

        var p1 = LicenGuardNativeClient.VerifyTokenStandalone(krRaw, SimpleJson.GetString(vec, "valid_token"));
        Assert.Equal("lic_vector_001", SimpleJson.GetString(p1, "lic_id"));

        var p2 = LicenGuardNativeClient.VerifyTokenStandalone(krPem, SimpleJson.GetString(vec, "valid_pem_token"));
        Assert.Equal("lic_vector_001", SimpleJson.GetString(p2, "lic_id"));

        var tamperedEx = Assert.Throws<LicenseException>(() =>
            LicenGuardNativeClient.VerifyTokenStandalone(krRaw, SimpleJson.GetString(vec, "tampered_token")));
        Assert.Equal(NativeErrorCodes.NonceReplayOrSigInvalid, tamperedEx.Code);

        var envObj = SimpleJson.GetObject(vec, "valid_envelope");
        var envJson = SimpleJson.Serialize(envObj);
        var envNonce = SimpleJson.GetString(envObj, "nonce");
        LicenGuardNativeClient.VerifyResponseEnvelopeStandalone(krRaw, envJson, envNonce);

        var replayEx = Assert.Throws<LicenseException>(() =>
            LicenGuardNativeClient.VerifyResponseEnvelopeStandalone(krRaw, envJson, "wrong-nonce"));
        Assert.Equal(NativeErrorCodes.NonceReplayOrSigInvalid, replayEx.Code);
    }

    [Fact]
    public void NativePInvoke_SixStepPipeline_Grace_Rollback_Fingerprint_Tombstone()
    {
        var vec = LoadVectorObject();
        var productCode = SimpleJson.GetString(vec, "product_code");
        var kid = SimpleJson.GetString(vec, "kid");
        var pubRaw = SimpleJson.GetString(vec, "public_key_raw_b64");
        var expectedHashes = SimpleJson.GetObject(vec, "expected_factor_hashes");
        var validToken = SimpleJson.GetString(vec, "valid_token");
        var validPem = SimpleJson.GetString(vec, "valid_pem_token");

        var fp = new FingerprintFactors
        {
            BoardUuid = SimpleJson.GetString(expectedHashes, "board_uuid"),
            DiskSerial = SimpleJson.GetString(expectedHashes, "disk_serial"),
            CpuSig = SimpleJson.GetString(expectedHashes, "cpu_sig"),
            MacSet = new List<string> { SimpleJson.GetString(expectedHashes, "mac") }
        };

        var pipeDir = Path.Combine(_tempDir, "pipeline");
        using var client = new LicenGuardNativeClient(new UnitySdkConfig
        {
            ProductCode = productCode,
            PublicKeyring = new Dictionary<string, string> { [kid] = pubRaw },
            StorageDirectory = pipeDir,
            AppBuildTime = DateTimeOffset.FromUnixTimeSeconds(1800000000)
        });
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1800000000), fp);

        // 1. Valid offline import
        var status = client.ImportOfflineLicense(validPem);
        Assert.True(status.IsValid);
        Assert.False(status.InGracePeriod);
        Assert.True(client.HasFeature("ai_copilot"));
        Assert.False(client.HasFeature("audit_export"));
        Assert.True(client.TryGetQuota("max_users", out var maxUsers));
        Assert.Equal(200, maxUsers);
        client.CheckQuota("max_users", 150);
        Assert.Equal(
            NativeErrorCodes.QuotaExceeded,
            Assert.Throws<LicenseException>(() => client.CheckQuota("max_users", 201)).Code);

        // 2. MAC drift only (80 >= 70) -> passes
        fp.MacSet = new List<string> { LicenGuardNativeClient.ComputeFactorHash(productCode, "mac", "11:22:33:44:55:66") };
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1800000000), fp);
        Assert.True(client.ValidateAndLoadToken(validToken).IsValid);

        // 3. Board + Disk mismatch (40 < 70) -> FINGERPRINT_MISMATCH
        var origBoard = fp.BoardUuid;
        fp.BoardUuid = "sha256:other_board";
        fp.DiskSerial = "sha256:other_disk";
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1800000000), fp);
        Assert.Equal(
            NativeErrorCodes.FingerprintMismatch,
            Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(validToken)).Code);
        fp.BoardUuid = origBoard;
        fp.DiskSerial = SimpleJson.GetString(expectedHashes, "disk_serial");

        // 4. Grace period (+2d after exp 1893456000)
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1893456000 + 2 * 86400), fp);
        Assert.True(client.ValidateAndLoadToken(validToken).InGracePeriod);

        // 5. Clock rollback (-10d)
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1893456000 - 10 * 86400), fp);
        Assert.Equal(
            NativeErrorCodes.ClockRollbackDetected,
            Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(validToken)).Code);

        // 6. Expired past grace (+8d)
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1893456000 + 8 * 86400), fp);
        Assert.Equal(
            NativeErrorCodes.LicExpired,
            Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(validToken)).Code);

        // 7. HWM backup anchor tampering detection
        var hwmBak = Path.Combine(pipeDir, ".hwm_DATAV_PRO.bak");
        Assert.True(File.Exists(hwmBak));
        File.WriteAllText(hwmBak, "{\"last_seen_ts\":1,\"max_revocation_seq\":0,\"highest_revision\":0,\"hmac\":\"bad\"}");
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1893456000 + 2 * 86400), fp);
        Assert.Equal(
            NativeErrorCodes.ClockRollbackDetected,
            Assert.Throws<LicenseException>(() => client.ValidateAndLoadToken(validToken)).Code);

        // 8. Tombstone block + tamper detection
        var tombDir = Path.Combine(_tempDir, "tombstone");
        using var client2 = new LicenGuardNativeClient(new UnitySdkConfig
        {
            ProductCode = productCode,
            PublicKeyring = new Dictionary<string, string> { [kid] = pubRaw },
            StorageDirectory = tombDir
        });
        client2.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1800000000), fp);
        client2.ImportOfflineLicense(validPem);
        var receipt = client2.DeactivateOffline();
        Assert.False(string.IsNullOrEmpty(receipt.ReceiptDigest));
        Assert.Equal(
            NativeErrorCodes.TombstoneBlocked,
            Assert.Throws<LicenseException>(() => client2.ImportOfflineLicense(validPem)).Code);

        // Deleting single tombstone backup anchor must still block
        var tombBak = Path.Combine(tombDir, ".tombstones_DATAV_PRO.bak");
        Assert.True(File.Exists(tombBak));
        File.Delete(tombBak);
        Assert.Equal(
            NativeErrorCodes.TombstoneBlocked,
            Assert.Throws<LicenseException>(() => client2.ImportOfflineLicense(validPem)).Code);
    }

    [Fact]
    public void NativePInvoke_AntiPatch_DeriveKeyAndUnsealProtectedBlob()
    {
        var vec = LoadVectorObject();
        var productCode = SimpleJson.GetString(vec, "product_code");
        var kid = SimpleJson.GetString(vec, "kid");
        var pubRaw = SimpleJson.GetString(vec, "public_key_raw_b64");
        var expectedHashes = SimpleJson.GetObject(vec, "expected_factor_hashes");
        var validPem = SimpleJson.GetString(vec, "valid_pem_token");

        var secretPlain = Encoding.UTF8.GetBytes("{\"level_secret\":\"Unity核心关卡数据-中文UTF8\"}");
        var sealedBlob = SealBlobMatchingDevDefaultSecret(productCode, "ai_copilot", "level_01", secretPlain);

        using var client = new LicenGuardNativeClient(new UnitySdkConfig
        {
            ProductCode = productCode,
            PublicKeyring = new Dictionary<string, string> { [kid] = pubRaw },
            StorageDirectory = Path.Combine(_tempDir, "seal_test")
        });

        // Unactivated must refuse
        Assert.Equal(
            NativeErrorCodes.NotActivated,
            Assert.Throws<LicenseException>(() => client.DeriveFeatureKey("ai_copilot", "level_01")).Code);
        Assert.Equal(
            NativeErrorCodes.NotActivated,
            Assert.Throws<LicenseException>(() => client.UnsealProtectedData("ai_copilot", "level_01", sealedBlob)).Code);

        var fp = new FingerprintFactors
        {
            BoardUuid = SimpleJson.GetString(expectedHashes, "board_uuid"),
            DiskSerial = SimpleJson.GetString(expectedHashes, "disk_serial"),
            CpuSig = SimpleJson.GetString(expectedHashes, "cpu_sig"),
            MacSet = new List<string> { SimpleJson.GetString(expectedHashes, "mac") }
        };
        client.SetTestOverrides(DateTimeOffset.FromUnixTimeSeconds(1800000000), fp);
        client.ImportOfflineLicense(validPem);

        // Enabled feature decrypts exact bytes
        var key = client.DeriveFeatureKey("ai_copilot", "level_01");
        Assert.Equal(32, key.Length);
        var plain = client.UnsealProtectedData("ai_copilot", "level_01", sealedBlob);
        Assert.Equal(secretPlain, plain);

        // Disabled feature rejected natively
        Assert.Equal(
            NativeErrorCodes.FeatureNotEnabled,
            Assert.Throws<LicenseException>(() => client.UnsealProtectedData("audit_export", "level_01", sealedBlob)).Code);

        // Tampered ciphertext rejected natively
        var tampered = (byte[])sealedBlob.Clone();
        tampered[tampered.Length - 1] ^= 0xFF;
        Assert.Equal(
            NativeErrorCodes.DecryptionFailed,
            Assert.Throws<LicenseException>(() => client.UnsealProtectedData("ai_copilot", "level_01", tampered)).Code);
    }

    [Fact]
    public void NativePInvoke_WindowsHardwareFingerprint_And_AndroidHints()
    {
        // Real Windows hardware collection
        using var winClient = new LicenGuardNativeClient(new UnitySdkConfig
        {
            ProductCode = "WIN-FP-TEST",
            StorageDirectory = Path.Combine(_tempDir, "win_fp")
        });
        var winReqObj = SimpleJson.ParseObject(winClient.ExportMachineRequestJson());
        var winFp = SimpleJson.GetObject(winReqObj, "fp_factors");
        Assert.StartsWith("sha256:", SimpleJson.GetString(winFp, "board_uuid"));
        Assert.StartsWith("sha256:", SimpleJson.GetString(winFp, "disk_serial"));
        Assert.StartsWith("sha256:", SimpleJson.GetString(winFp, "cpu_sig"));
        Assert.True(SimpleJson.GetArray(winFp, "mac_set").Count > 0);
        Assert.Equal("PHYSICAL", SimpleJson.GetString(winReqObj, "env"));

        // Android hint mode (normalized to PHYSICAL for Go server parity)
        using var androidClient = new LicenGuardNativeClient(new UnitySdkConfig
        {
            ProductCode = "ANDROID-FP-TEST",
            EnvironmentType = "ANDROID",
            StorageDirectory = Path.Combine(_tempDir, "android_fp"),
            PlatformHints = new PlatformHints
            {
                AndroidId = "9774d56d682e549c",
                WidevineId = "d2lkZXZpbmUtZGV2aWNlLWlk",
                DeviceUniqueId = "unity-android-uid",
                Hostname = "测试安卓设备",
                OsInfo = "Android 14 / API 34"
            }
        });
        var andReqObj = SimpleJson.ParseObject(androidClient.ExportMachineRequestJson());
        Assert.Equal("PHYSICAL", SimpleJson.GetString(andReqObj, "env"));
        Assert.Equal("测试安卓设备", SimpleJson.GetString(andReqObj, "hostname"));
        var andFp = SimpleJson.GetObject(andReqObj, "fp_factors");
        Assert.Equal(
            LicenGuardNativeClient.ComputeFactorHash("ANDROID-FP-TEST", "board_uuid", "d2lkZXZpbmUtZGV2aWNlLWlk"),
            SimpleJson.GetString(andFp, "board_uuid"));
    }

    private static int GetFreeTcpPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    [Fact]
    public async Task NativePInvoke_LiveE2E_WithGoServer()
    {
        var repoRoot = FindRepoRoot();
        var serverDir = Path.Combine(repoRoot, "server");
        var port = GetFreeTcpPort();
        var serverUrl = $"http://127.0.0.1:{port}";
        var snapshotPath = Path.Combine(_tempDir, "e2e_snapshot.json");

        var psi = new ProcessStartInfo("go", "run ./cmd/api")
        {
            WorkingDirectory = serverDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        psi.Environment["PORT"] = port.ToString();
        psi.Environment["STORAGE_DRIVER"] = "memory";
        psi.Environment["DATA_FILE"] = snapshotPath;

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start Go server");
        try
        {
            using var adminHttp = new HttpClient { BaseAddress = new Uri(serverUrl + "/") };
            // Wait until server is ready (up to 30s for first `go run` compile)
            var ready = false;
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                if (proc.HasExited)
                {
                    var stderr = await proc.StandardError.ReadToEndAsync();
                    throw new InvalidOperationException($"Go server exited early: {stderr}");
                }
                try
                {
                    var ping = await adminHttp.GetAsync("healthz");
                    if (ping.IsSuccessStatusCode || ping.StatusCode == HttpStatusCode.NotFound)
                    {
                        ready = true;
                        break;
                    }
                }
                catch
                {
                    await Task.Delay(250);
                }
            }
            Assert.True(ready, "Timed out waiting for Go server to start");

            // 1. Admin Login
            var loginResp = await adminHttp.PostAsJsonAsync("api/v1/admin/auth/login", new
            {
                username = "admin",
                password = "Admin@123456"
            });
            loginResp.EnsureSuccessStatusCode();
            var loginDoc = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
            var jwt = loginDoc.GetProperty("token").GetString();
            adminHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt);

            // 2. Create Product
            var prodCode = "UNITY-E2E-" + Random.Shared.Next(1000, 9999);
            var prodResp = await adminHttp.PostAsJsonAsync("api/v1/admin/products", new
            {
                code = prodCode,
                name = "Unity Native E2E Product",
                description = "Rust + P/Invoke Verification"
            });
            prodResp.EnsureSuccessStatusCode();
            var prodDoc = await prodResp.Content.ReadFromJsonAsync<JsonElement>();
            var productId = prodDoc.GetProperty("product").GetProperty("id").GetString();
            var kid = prodDoc.GetProperty("initial_key").GetProperty("kid").GetString();
            var pubKeyB64 = prodDoc.GetProperty("initial_key").GetProperty("public_key_raw_b64").GetString();

            // 3. Create Customer with Chinese UTF-8 name
            var custResp = await adminHttp.PostAsJsonAsync("api/v1/admin/customers", new
            {
                code = "CUST-U-" + Random.Shared.Next(1000, 9999),
                name = "某能源科技有限公司",
                contact_email = "unity@demo.local"
            });
            custResp.EnsureSuccessStatusCode();
            var custDoc = await custResp.Content.ReadFromJsonAsync<JsonElement>();
            var customerId = custDoc.GetProperty("id").GetString();

            // 4. Issue Hybrid License
            var licResp = await adminHttp.PostAsJsonAsync("api/v1/admin/licenses", new
            {
                product_id = productId,
                customer_id = customerId,
                edition = "ENTERPRISE",
                mode = "HYBRID",
                duration_days = 365,
                maintenance_days = 365,
                max_activations = 2,
                rehost_limit = 2,
                features = new Dictionary<string, bool> { ["ai_copilot"] = true, ["multi_tenant"] = false },
                quotas = new Dictionary<string, long> { ["max_users"] = 100 }
            });
            licResp.EnsureSuccessStatusCode();
            var licDoc = await licResp.Content.ReadFromJsonAsync<JsonElement>();
            var licenseId = licDoc.GetProperty("license").GetProperty("id").GetString();
            var plainKey = licDoc.GetProperty("plain_license_key").GetString();

            // 5. Online Activate via Rust Native SDK
            using var sdk = new LicenGuardNativeClient(new UnitySdkConfig
            {
                ProductCode = prodCode,
                ServerUrl = serverUrl,
                AppVersion = "2.1.0",
                StorageDirectory = Path.Combine(_tempDir, "e2e_online"),
                PublicKeyring = new Dictionary<string, string> { [kid] = pubKeyB64 }
            });

            var actStatus = await sdk.ActivateOnlineAsync(plainKey);
            Assert.True(actStatus.IsValid);
            Assert.Equal("某能源科技有限公司", actStatus.CustomerName);
            Assert.True(sdk.HasFeature("ai_copilot"));
            Assert.False(sdk.HasFeature("multi_tenant"));

            // Seal & unseal with active online license
            var payloadBytes = Encoding.UTF8.GetBytes("protected-runtime-config");
            var sealedAsset = SealBlobMatchingDevDefaultSecret(prodCode, "ai_copilot", "cfg", payloadBytes);
            Assert.Equal(payloadBytes, sdk.UnsealProtectedData("ai_copilot", "cfg", sealedAsset));

            // 6. Toggle entitlement -> Heartbeat syncs new entitlement
            var entResp = await adminHttp.PostAsJsonAsync($"api/v1/admin/licenses/{licenseId}/entitlements", new
            {
                features = new Dictionary<string, bool> { ["ai_copilot"] = true, ["multi_tenant"] = true },
                quotas = new Dictionary<string, long> { ["max_users"] = 500 }
            });
            entResp.EnsureSuccessStatusCode();

            var hbStatus = await sdk.HeartbeatAsync();
            Assert.True(hbStatus.IsValid);
            Assert.True(sdk.HasFeature("multi_tenant"));
            Assert.True(sdk.TryGetQuota("max_users", out var updatedQuota));
            Assert.Equal(500, updatedQuota);

            // 7. Offline export .req -> Admin offline issue -> Import -> Deactivate .receipt -> Rehost verify
            using var offSdk = new LicenGuardNativeClient(new UnitySdkConfig
            {
                ProductCode = prodCode,
                ServerUrl = serverUrl,
                AppVersion = "2.1.0",
                StorageDirectory = Path.Combine(_tempDir, "e2e_offline"),
                PublicKeyring = new Dictionary<string, string> { [kid] = pubKeyB64 }
            });

            var reqJson = offSdk.ExportMachineRequestJson();
            var offIssueResp = await adminHttp.PostAsJsonAsync("api/v1/admin/licenses/offline-issue", new
            {
                license_id = licenseId,
                machine_request = reqJson
            });
            offIssueResp.EnsureSuccessStatusCode();
            var offIssueDoc = await offIssueResp.Content.ReadFromJsonAsync<JsonElement>();
            var licPem = offIssueDoc.GetProperty("license_pem").GetString();

            var offStatus = offSdk.ImportOfflineLicense(licPem);
            Assert.True(offStatus.IsValid);
            Assert.Equal("OFFLINE", offStatus.Mode);
            Assert.Equal("某能源科技有限公司", offStatus.CustomerName);

            var receiptJson = offSdk.DeactivateOfflineJson();
            var rehostResp = await adminHttp.PostAsJsonAsync($"api/v1/admin/licenses/{licenseId}/rehost-verify", new
            {
                receipt = receiptJson
            });
            rehostResp.EnsureSuccessStatusCode();
            var rehostDoc = await rehostResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(1, rehostDoc.GetProperty("rehost_count").GetInt32());
        }
        finally
        {
            if (!proc.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                proc.WaitForExit(3000);
            }
        }
    }

    [Fact]
    public void QrCodeEncoder_EncodesMachineRequestPayloadWithFinderPatterns()
    {
        string json = "{\"product_code\":\"APP-UNITY\",\"machine_id\":\"M1234567890\",\"nonce\":\"n-123\"}";
        bool[,] matrix = QrCodeEncoder.Encode(json);

        int size = matrix.GetLength(0);
        Assert.Equal(size, matrix.GetLength(1));
        Assert.True(size >= 21);
        Assert.Equal(0, (size - 17) % 4);

        // Top-left 7x7 finder pattern outer border & center must be dark
        Assert.True(matrix[0, 0]);
        Assert.True(matrix[0, 6]);
        Assert.True(matrix[6, 0]);
        Assert.True(matrix[3, 3]);
        Assert.False(matrix[1, 1]);
    }

    [Fact]
    public void QrCodeEncoder_HandlesLargerPayloadsAcrossVersions()
    {
        string payload = new string('A', 400);
        bool[,] matrix = QrCodeEncoder.Encode(payload);
        Assert.True(matrix.GetLength(0) >= 45);
    }

    [Fact]
    public void ActivationErrorFormatter_MapsKnownErrorCodesToChinese()
    {
        string seatMsg = ActivationErrorFormatter.Format(NativeErrorCodes.SeatLimitExceeded);
        Assert.Contains(NativeErrorCodes.SeatLimitExceeded, seatMsg);
        Assert.Contains("上限", seatMsg);

        string expiredMsg = ActivationErrorFormatter.Format(NativeErrorCodes.LicExpired);
        Assert.Contains("到期", expiredMsg);

        string fallbackMsg = ActivationErrorFormatter.Format("CUSTOM_ERR", "自定义错误");
        Assert.Equal("CUSTOM_ERR: 自定义错误", fallbackMsg);
    }
}
