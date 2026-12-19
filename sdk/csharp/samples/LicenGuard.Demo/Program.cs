using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using LicenGuard.Sdk;
using LicenGuard.Sdk.Models;

var serverUrl = "http://127.0.0.1:8080";
for (var i = 0; i < args.Length - 1; i++)
{
    if (args[i] == "--server")
    {
        serverUrl = args[i + 1];
    }
}

Console.WriteLine($"[Demo] Connecting to LicenGuard server: {serverUrl}");
using var adminHttp = new HttpClient { BaseAddress = new Uri(serverUrl.TrimEnd('/') + "/") };

// 1. Admin Login
var loginResp = await adminHttp.PostAsJsonAsync("api/v1/admin/auth/login", new
{
    username = "admin",
    password = "Admin@123456"
});
loginResp.EnsureSuccessStatusCode();
var loginDoc = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
var adminJwt = loginDoc.GetProperty("token").GetString()!;
adminHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminJwt);
Console.WriteLine("[Demo] 1. Admin logged in.");

// 2. Create Product & get initial Ed25519 Public Key
var prodCode = "CSHARP-DEMO-" + Random.Shared.Next(1000, 9999);
var prodResp = await adminHttp.PostAsJsonAsync("api/v1/admin/products", new
{
    code = prodCode,
    name = "C# Demo Product",
    description = "E2E Verification Product"
});
prodResp.EnsureSuccessStatusCode();
var prodDoc = await prodResp.Content.ReadFromJsonAsync<JsonElement>();
var productId = prodDoc.GetProperty("product").GetProperty("id").GetString()!;
var kid = prodDoc.GetProperty("initial_key").GetProperty("kid").GetString()!;
var pubKeyB64 = prodDoc.GetProperty("initial_key").GetProperty("public_key_raw_b64").GetString()!;
Console.WriteLine($"[Demo] 2. Created product {prodCode} with Ed25519 key {kid}");

// 3. Create Customer
var custResp = await adminHttp.PostAsJsonAsync("api/v1/admin/customers", new
{
    code = "CUST-" + Random.Shared.Next(1000, 9999),
    name = "Demo Enterprise Client",
    contact_email = "ops@demo.local"
});
custResp.EnsureSuccessStatusCode();
var custDoc = await custResp.Content.ReadFromJsonAsync<JsonElement>();
var customerId = custDoc.GetProperty("id").GetString()!;

// 4. Issue Hybrid License (max_activations=2, rehost_limit=2)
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
var licenseId = licDoc.GetProperty("license").GetProperty("id").GetString()!;
var plainKey = licDoc.GetProperty("plain_license_key").GetString()!;
Console.WriteLine($"[Demo] 3. Issued license {licenseId}, key={plainKey}");

// 5. Initialize C# Client SDK & Online Activate
var tempStorage = Path.Combine(Path.GetTempPath(), "lg_demo_" + Guid.NewGuid().ToString("N"));
try
{
    using var sdk = new LicenGuardClient(new SdkConfig
    {
        ProductCode = prodCode,
        ServerUrl = serverUrl,
        AppVersion = "2.1.0",
        StorageDirectory = tempStorage,
        PublicKeyring = new Dictionary<string, string> { [kid] = pubKeyB64 }
    });

    var status = await sdk.ActivateOnlineAsync(plainKey);
    Console.WriteLine($"[Demo] 4. Online activation OK: edition={status.Edition}, ai_copilot={sdk.HasFeature("ai_copilot")}, multi_tenant={sdk.HasFeature("multi_tenant")}");
    if (!status.IsValid || !sdk.HasFeature("ai_copilot") || sdk.HasFeature("multi_tenant"))
    {
        throw new Exception("Initial feature assertions failed");
    }

    // 6. Admin dynamically toggles entitlement -> Heartbeat syncs new entitlement!
    var entResp = await adminHttp.PostAsJsonAsync($"api/v1/admin/licenses/{licenseId}/entitlements", new
    {
        features = new Dictionary<string, bool> { ["ai_copilot"] = true, ["multi_tenant"] = true },
        quotas = new Dictionary<string, long> { ["max_users"] = 500 }
    });
    entResp.EnsureSuccessStatusCode();

    var hbStatus = await sdk.HeartbeatAsync();
    Console.WriteLine($"[Demo] 5. Heartbeat sync OK: revision={hbStatus.Revision}, multi_tenant={sdk.HasFeature("multi_tenant")}");
    if (!sdk.HasFeature("multi_tenant"))
    {
        throw new Exception("Heartbeat failed to sync updated entitlement");
    }

    // 7. Offline flow: Export .req -> Admin issues .lic -> ImportOfflineLicense -> DeactivateOffline (.receipt) -> Admin verifies rehost
    var storageOffline = Path.Combine(tempStorage, "offline");
    using var offlineSdk = new LicenGuardClient(new SdkConfig
    {
        ProductCode = prodCode,
        ServerUrl = serverUrl,
        AppVersion = "2.1.0",
        StorageDirectory = storageOffline,
        PublicKeyring = new Dictionary<string, string> { [kid] = pubKeyB64 }
    });
    var machineReqJson = offlineSdk.ExportMachineRequestJson();
    var offResp = await adminHttp.PostAsJsonAsync("api/v1/admin/licenses/offline-issue", new
    {
        license_id = licenseId,
        machine_request = machineReqJson
    });
    offResp.EnsureSuccessStatusCode();
    var offDoc = await offResp.Content.ReadFromJsonAsync<JsonElement>();
    var licPem = offDoc.GetProperty("license_pem").GetString()!;

    var offStatus = offlineSdk.ImportOfflineLicense(licPem);
    Console.WriteLine($"[Demo] 6. Offline import OK: mode={offStatus.Mode}, activation_id={offStatus.ActivationId}");

    var receiptJson = offlineSdk.DeactivateOfflineJson();
    var rehostResp = await adminHttp.PostAsJsonAsync($"api/v1/admin/licenses/{licenseId}/rehost-verify", new
    {
        receipt = receiptJson
    });
    rehostResp.EnsureSuccessStatusCode();
    var rehostDoc = await rehostResp.Content.ReadFromJsonAsync<JsonElement>();
    Console.WriteLine($"[Demo] 7. Offline rehost verified! rehost_count={rehostDoc.GetProperty("rehost_count").GetInt32()}, current_activations={rehostDoc.GetProperty("current_activations").GetInt32()}");
    Console.WriteLine("[Demo] ALL E2E CHECKS PASSED.");
}
finally
{
    if (Directory.Exists(tempStorage))
    {
        Directory.Delete(tempStorage, recursive: true);
    }
}
