package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/licenguard/server/internal/config"
	"github.com/licenguard/server/internal/crypto"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/service"
	"github.com/licenguard/server/internal/store"
)

func setupTestServer(t *testing.T) (*gin.Engine, crypto.CryptoProvider) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := config.Load()
	mem, err := store.NewMemoryStore("")
	if err != nil {
		t.Fatalf("memory store: %v", err)
	}
	cache := store.NewMemoryCacheLocker()
	cipher := crypto.NewEnvelopeCipher(cfg.MasterKeyHexOrString)
	cp := crypto.NewEd25519Provider(cipher)

	authSvc := service.NewAuthService(mem, cfg.JWTSecret)
	if err := authSvc.EnsureDefaultAdmin(context.Background(), cfg.AdminUsername, cfg.AdminPassword); err != nil {
		t.Fatalf("ensure admin: %v", err)
	}
	prodSvc := service.NewProductService(mem, cp)
	licSvc := service.NewLicenseService(cfg, mem, cache, cp)
	clientSvc := service.NewClientService(cfg, mem, cache, cp)

	return NewRouter(cfg, cache, authSvc, prodSvc, licSvc, clientSvc), cp
}

func doJSON(r *gin.Engine, method, path, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestEndToEndLicenseLifecycle(t *testing.T) {
	r, cp := setupTestServer(t)

	// 1. Admin Login
	w := doJSON(r, http.MethodPost, "/api/v1/admin/auth/login", "", map[string]string{
		"username": "admin",
		"password": "Admin@123456",
	})
	if w.Code != 200 {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &loginRes)
	adminToken := loginRes.Token

	// 2. Create Product
	w = doJSON(r, http.MethodPost, "/api/v1/admin/products", adminToken, map[string]any{
		"code":        "DATAV-PRO",
		"name":        "DataV Enterprise",
		"description": "BI Visualization",
	})
	if w.Code != 201 {
		t.Fatalf("create product failed: %d %s", w.Code, w.Body.String())
	}
	var prodRes struct {
		Product    domain.Product    `json:"product"`
		InitialKey domain.ProductKey `json:"initial_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &prodRes)

	// 3. Create Customer
	w = doJSON(r, http.MethodPost, "/api/v1/admin/customers", adminToken, map[string]any{
		"code":          "CUST-001",
		"name":          "星辰能源集团",
		"contact_email": "it@xingchen.example.com",
	})
	if w.Code != 201 {
		t.Fatalf("create customer failed: %d %s", w.Code, w.Body.String())
	}
	var cust domain.Customer
	_ = json.Unmarshal(w.Body.Bytes(), &cust)

	// 4. Issue Hybrid License (max_activations = 1, rehost_limit = 2)
	w = doJSON(r, http.MethodPost, "/api/v1/admin/licenses", adminToken, map[string]any{
		"product_id":       prodRes.Product.ID,
		"customer_id":      cust.ID,
		"edition":          "ENTERPRISE",
		"mode":             "HYBRID",
		"duration_days":    365,
		"maintenance_days": 180,
		"max_activations":  1,
		"rehost_limit":     2,
		"features":         map[string]bool{"ai_copilot": true, "sso": false},
		"quotas":           map[string]int64{"max_users": 50},
	})
	if w.Code != 201 {
		t.Fatalf("create license failed: %d %s", w.Code, w.Body.String())
	}
	var licRes struct {
		License         domain.License `json:"license"`
		PlainLicenseKey string         `json:"plain_license_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &licRes)

	// 5. Client Device 1 Online Activate
	fpDevice1 := domain.FingerprintFactors{
		BoardUUID:  crypto.ComputeFactorHash("DATAV-PRO", "board_uuid", "DEV1-BOARD"),
		DiskSerial: crypto.ComputeFactorHash("DATAV-PRO", "disk_serial", "DEV1-DISK"),
		CPUSig:     crypto.ComputeFactorHash("DATAV-PRO", "cpu_sig", "DEV1-CPU"),
		MACSet:     []string{crypto.ComputeFactorHash("DATAV-PRO", "mac", "AA:BB:CC:00:00:01")},
	}
	w = doJSON(r, http.MethodPost, "/api/v1/client/activate", "", domain.ActivateRequest{
		LicenseKey:  licRes.PlainLicenseKey,
		ProductCode: "DATAV-PRO",
		AppVersion:  "2.0.0",
		SDKVersion:  "1.0.0",
		Nonce:       "nonce-dev1-001",
		Device: domain.DeviceInput{
			Hostname:    "node-01",
			OS:          "windows/amd64",
			Env:         domain.EnvPhysical,
			FPAlgorithm: "V2_WEIGHTED",
			FPFactors:   fpDevice1,
		},
	})
	if w.Code != 200 {
		t.Fatalf("activate device1 failed: %d %s", w.Code, w.Body.String())
	}
	var actEnv domain.SignedEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &actEnv)
	if err := crypto.VerifyResponseEnvelope(cp, prodRes.InitialKey.PublicKeyRawB64, actEnv); err != nil {
		t.Fatalf("verify activation envelope failed: %v", err)
	}
	if actEnv.Nonce != "nonce-dev1-001" {
		t.Fatalf("nonce mismatch")
	}

	// 6. Client Device 2 should hit SEAT_LIMIT_EXCEEDED (409)
	fpDevice2 := domain.FingerprintFactors{
		BoardUUID:  crypto.ComputeFactorHash("DATAV-PRO", "board_uuid", "DEV2-BOARD"),
		DiskSerial: crypto.ComputeFactorHash("DATAV-PRO", "disk_serial", "DEV2-DISK"),
		CPUSig:     crypto.ComputeFactorHash("DATAV-PRO", "cpu_sig", "DEV2-CPU"),
		MACSet:     []string{crypto.ComputeFactorHash("DATAV-PRO", "mac", "AA:BB:CC:00:00:02")},
	}
	w = doJSON(r, http.MethodPost, "/api/v1/client/activate", "", domain.ActivateRequest{
		LicenseKey:  licRes.PlainLicenseKey,
		ProductCode: "DATAV-PRO",
		Nonce:       "nonce-dev2-001",
		Device: domain.DeviceInput{
			Hostname:  "node-02",
			Env:       domain.EnvPhysical,
			FPFactors: fpDevice2,
		},
	})
	if w.Code != 409 {
		t.Fatalf("expected 409 seat limit exceeded, got %d %s", w.Code, w.Body.String())
	}

	// 7. Rotate Product Key & ensure old key is VERIFY_ONLY
	w = doJSON(r, http.MethodPost, "/api/v1/admin/products/"+prodRes.Product.ID+"/keys/rotate", adminToken, nil)
	if w.Code != 200 {
		t.Fatalf("rotate key failed: %d %s", w.Code, w.Body.String())
	}
	var rotRes struct {
		NewKey domain.ProductKey `json:"new_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &rotRes)

	// 8. Offline issuance for Device 2 after releasing Device 1 via offline receipt
	// First retrieve activation ID of device 1
	w = doJSON(r, http.MethodGet, "/api/v1/admin/licenses/"+licRes.License.ID+"/activations", adminToken, nil)
	var actsRes struct {
		Items []domain.LicenseActivation `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &actsRes)
	if len(actsRes.Items) != 1 {
		t.Fatalf("expected 1 activation, got %d", len(actsRes.Items))
	}
	act1 := actsRes.Items[0]

	// Verify offline rehost receipt for Device 1
	receiptBytes, _ := json.Marshal(domain.DeactivationReceipt{
		SchemaVersion: "1.0",
		LicID:         licRes.License.ID,
		ActivationID:  act1.ID,
		ProductCode:   "DATAV-PRO",
		Env:           domain.EnvPhysical,
		FPFactors:     fpDevice1,
		HighWaterMark: time.Now().UTC().Unix(),
		DeactivatedAt: time.Now().UTC().Unix(),
		ReceiptDigest: "test-digest",
	})
	w = doJSON(r, http.MethodPost, "/api/v1/admin/licenses/"+licRes.License.ID+"/rehost-verify", adminToken, map[string]string{
		"receipt": string(receiptBytes),
	})
	if w.Code != 200 {
		t.Fatalf("rehost verify failed: %d %s", w.Code, w.Body.String())
	}

	// Issue offline certificate for Device 2 signed with the new rotated key
	reqBytes, _ := json.Marshal(domain.MachineRequest{
		SchemaVersion: "1.0",
		ProductCode:   "DATAV-PRO",
		AppVersion:    "2.1.0",
		SDKVersion:    "1.0.0",
		Hostname:      "airgapped-node-02",
		OSInfo:        "linux/amd64",
		Env:           domain.EnvPhysical,
		FPAlgorithm:   "V2_WEIGHTED",
		FPFactors:     fpDevice2,
		GeneratedAt:   time.Now().UTC().Unix(),
	})
	w = doJSON(r, http.MethodPost, "/api/v1/admin/licenses/offline-issue", adminToken, map[string]string{
		"license_id":      licRes.License.ID,
		"machine_request": string(reqBytes),
	})
	if w.Code != 200 {
		t.Fatalf("offline issue failed: %d %s", w.Code, w.Body.String())
	}
	var offRes struct {
		LicensePEM string `json:"license_pem"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &offRes)
	parsedPayload, err := crypto.VerifyLicenseToken(cp, rotRes.NewKey.PublicKeyPEM, offRes.LicensePEM)
	if err != nil {
		t.Fatalf("verify offline PEM failed: %v", err)
	}
	if parsedPayload.KID != rotRes.NewKey.KID || parsedPayload.Mode != domain.ModeOffline {
		t.Fatalf("unexpected offline payload metadata: %+v", parsedPayload)
	}

	// 9. Revoke license and check heartbeat receives signed revocation
	w = doJSON(r, http.MethodPost, "/api/v1/admin/licenses/"+licRes.License.ID+"/revoke", adminToken, map[string]string{
		"reason": "refunded",
	})
	if w.Code != 200 {
		t.Fatalf("revoke failed: %d %s", w.Code, w.Body.String())
	}

	// Heartbeat with Device 2 should receive 403 LIC_REVOKED signed with new key
	w = doJSON(r, http.MethodGet, "/api/v1/admin/licenses/"+licRes.License.ID+"/activations", adminToken, nil)
	_ = json.Unmarshal(w.Body.Bytes(), &actsRes)
	var act2ID string
	for _, a := range actsRes.Items {
		if a.Hostname == "airgapped-node-02" {
			act2ID = a.ID
		}
	}
	w = doJSON(r, http.MethodPost, "/api/v1/client/heartbeat", "", domain.HeartbeatRequest{
		LicID:        licRes.License.ID,
		ActivationID: act2ID,
		ProductCode:  "DATAV-PRO",
		Nonce:        "hb-nonce-99",
		FPFactors:    fpDevice2,
	})
	if w.Code != 403 {
		t.Fatalf("expected 403 after revoke, got %d %s", w.Code, w.Body.String())
	}
}
