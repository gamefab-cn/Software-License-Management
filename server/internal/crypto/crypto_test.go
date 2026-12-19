package crypto

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/licenguard/server/internal/domain"
)

func TestEnvelopeCipherRoundTrip(t *testing.T) {
	c := NewEnvelopeCipher("test-master-key-32-bytes-minimum!!")
	secret := []byte("super-secret-ed25519-private-key-material")
	enc, err := c.Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	dec, err := c.Decrypt(enc)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(dec) != string(secret) {
		t.Fatalf("roundtrip mismatch: got %q, want %q", dec, secret)
	}
}

func TestCanonicalizeJSONDeterminism(t *testing.T) {
	input := map[string]any{
		"z": 1,
		"a": "hello<world>&1",
		"m": map[string]any{"b": true, "a": []int{3, 1, 2}},
	}
	got, err := CanonicalizeJSON(input)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	want := `{"a":"hello<world>&1","m":{"a":[3,1,2],"b":true},"z":1}`
	if string(got) != want {
		t.Fatalf("canonical mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestFingerprintWeightedScoring(t *testing.T) {
	expected := domain.FingerprintFactors{
		BoardUUID:  ComputeFactorHash("DATAV-PRO", "board_uuid", "BOARD-001"),
		DiskSerial: ComputeFactorHash("DATAV-PRO", "disk_serial", "DISK-001"),
		CPUSig:     ComputeFactorHash("DATAV-PRO", "cpu_sig", "INTEL-I9"),
		MACSet:     []string{ComputeFactorHash("DATAV-PRO", "mac", "AA:BB:CC:DD:EE:01")},
	}

	// Same machine
	if score := MatchFingerprintScore(domain.EnvPhysical, expected, expected); score != 100 {
		t.Fatalf("expected 100, got %d", score)
	}

	// Changed NIC MAC only => 80 >= 70
	changedNIC := expected
	changedNIC.MACSet = []string{ComputeFactorHash("DATAV-PRO", "mac", "11:22:33:44:55:66")}
	if score := MatchFingerprintScore(domain.EnvPhysical, expected, changedNIC); score != 80 {
		t.Fatalf("expected 80 when NIC changed, got %d", score)
	}

	// Changed Motherboard + Disk => 40 < 70
	differentHost := expected
	differentHost.BoardUUID = ComputeFactorHash("DATAV-PRO", "board_uuid", "BOARD-OTHER")
	differentHost.DiskSerial = ComputeFactorHash("DATAV-PRO", "disk_serial", "DISK-OTHER")
	if score := MatchFingerprintScore(domain.EnvPhysical, expected, differentHost); score != 40 {
		t.Fatalf("expected 40 when board+disk changed, got %d", score)
	}
}

type TestVectorFile struct {
	Version               string                 `json:"version"`
	ProductCode           string                 `json:"product_code"`
	KID                   string                 `json:"kid"`
	PublicKeyRawB64       string                 `json:"public_key_raw_b64"`
	PublicKeyPEM          string                 `json:"public_key_pem"`
	FactorInputs          map[string]string      `json:"factor_inputs"`
	ExpectedFactorHashes  map[string]string      `json:"expected_factor_hashes"`
	Payload               domain.LicensePayload  `json:"payload"`
	ExpectedCanonicalJSON string                 `json:"expected_canonical_json"`
	ValidToken            string                 `json:"valid_token"`
	ValidPEMToken         string                 `json:"valid_pem_token"`
	TamperedToken         string                 `json:"tampered_token"`
	SampleEnvelopeData    map[string]any         `json:"sample_envelope_data"`
	ValidEnvelope         domain.SignedEnvelope  `json:"valid_envelope"`
}

func TestGenerateAndVerifySharedTestVectors(t *testing.T) {
	cipher := NewEnvelopeCipher("vector-test-master-key")
	provider := NewEd25519Provider(cipher)

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	kp, err := provider.ImportSeedKeyPair(seed)
	if err != nil {
		t.Fatalf("import seed: %v", err)
	}

	boardHash := ComputeFactorHash("DATAV-PRO", "board_uuid", "MB-UUID-998877")
	diskHash := ComputeFactorHash("DATAV-PRO", "disk_serial", "NVME-SN-112233")
	cpuHash := ComputeFactorHash("DATAV-PRO", "cpu_sig", "X86_64-FAMILY6-MODEL154")
	macHash := ComputeFactorHash("DATAV-PRO", "mac", "00:1A:2B:3C:4D:5E")

	exp := int64(1893456000)
	maint := int64(1861920000)
	payload := domain.LicensePayload{
		SchemaVersion:    "1.0",
		LicID:            "lic_vector_001",
		Revision:         1,
		KID:              "key_datav_vector_01",
		Alg:              AlgEd25519,
		Iss:              "licenguard.local",
		Iat:              1797600000,
		Nbf:              1797600000,
		Exp:              &exp,
		MaintenanceUntil: &maint,
		GracePeriodSec:   604800,
		Mode:             domain.ModeHybrid,
		Customer:         domain.PayloadCustomer{ID: "cust_001", Name: "Acme Corp"},
		Product:          domain.PayloadProduct{Code: "DATAV-PRO", Edition: "ENTERPRISE"},
		Binding: domain.PayloadBinding{
			Type:           "NODE_LOCKED",
			MaxActivations: 5,
			ActivationID:   "act_vector_001",
			FPAlgorithm:    "V2_WEIGHTED",
			FPThreshold:    70,
			FPFactors: domain.FingerprintFactors{
				BoardUUID:  boardHash,
				DiskSerial: diskHash,
				CPUSig:     cpuHash,
				MACSet:     []string{macHash},
			},
			Env: domain.EnvPhysical,
		},
		Features:      map[string]bool{"ai_copilot": true, "audit_export": false},
		Quotas:        map[string]int64{"max_users": 200, "max_devices": 5000},
		RevocationSeq: 12,
		Nonce:         "a1b2c3d4e5f60718293a4b5c6d7e8f90",
	}

	token, canonicalBytes, _, err := SignLicensePayload(provider, kp.EncryptedPriv, payload)
	if err != nil {
		t.Fatalf("sign payload: %v", err)
	}
	if _, err := VerifyLicenseToken(provider, kp.PublicKeyRawB64, token); err != nil {
		t.Fatalf("verify raw pubkey failed: %v", err)
	}
	pemToken := WrapPEM(token)
	if _, err := VerifyLicenseToken(provider, kp.PublicKeyPEM, pemToken); err != nil {
		t.Fatalf("verify pem pubkey failed: %v", err)
	}

	// Flip 1 character in signature to create tampered vector
	tampered := token[:len(token)-2] + "AA"
	if tampered == token {
		tampered = token[:len(token)-2] + "BB"
	}
	if _, err := VerifyLicenseToken(provider, kp.PublicKeyRawB64, tampered); err == nil {
		t.Fatalf("tampered token must fail verification")
	}

	envData := map[string]any{
		"lic_id":       "lic_vector_001",
		"status":       "ACTIVE",
		"max_seats":    5,
	}
	env, err := SignResponseEnvelope(provider, kp.EncryptedPriv, "key_datav_vector_01", 1797600120, "nonce_xyz_123", "OK", "", envData)
	if err != nil {
		t.Fatalf("sign envelope: %v", err)
	}
	if err := VerifyResponseEnvelope(provider, kp.PublicKeyRawB64, *env); err != nil {
		t.Fatalf("verify envelope: %v", err)
	}

	vec := TestVectorFile{
		Version:         "1.0",
		ProductCode:     "DATAV-PRO",
		KID:             "key_datav_vector_01",
		PublicKeyRawB64: kp.PublicKeyRawB64,
		PublicKeyPEM:    kp.PublicKeyPEM,
		FactorInputs: map[string]string{
			"board_uuid":  "MB-UUID-998877",
			"disk_serial": "NVME-SN-112233",
			"cpu_sig":     "X86_64-FAMILY6-MODEL154",
			"mac":         "00:1A:2B:3C:4D:5E",
		},
		ExpectedFactorHashes: map[string]string{
			"board_uuid":  boardHash,
			"disk_serial": diskHash,
			"cpu_sig":     cpuHash,
			"mac":         macHash,
		},
		Payload:               payload,
		ExpectedCanonicalJSON: string(canonicalBytes),
		ValidToken:            token,
		ValidPEMToken:         pemToken,
		TamperedToken:         tampered,
		SampleEnvelopeData:    envData,
		ValidEnvelope:         *env,
	}

	// Write deterministic shared test vectors for C# SDK cross-language validation
	outPath := filepath.Join("..", "..", "..", "sdk", "test-vectors", "ed25519-v1.json")
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatalf("mkdir test-vectors: %v", err)
	}
	outBytes, err := json.MarshalIndent(vec, "", "  ")
	if err != nil {
		t.Fatalf("marshal vector: %v", err)
	}
	if err := os.WriteFile(outPath, outBytes, 0o644); err != nil {
		t.Fatalf("write vector file: %v", err)
	}
}
