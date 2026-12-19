package domain

import "time"

const (
	KeyStatusActive     = "ACTIVE"
	KeyStatusVerifyOnly = "VERIFY_ONLY"
	KeyStatusRevoked    = "REVOKED"

	ModeOnline  = "ONLINE"
	ModeHybrid  = "HYBRID"
	ModeOffline = "OFFLINE"

	LicStatusDraft     = "DRAFT"
	LicStatusPending   = "PENDING_APPROVAL"
	LicStatusIssued    = "ISSUED"
	LicStatusActive    = "ACTIVE"
	LicStatusSuspended = "SUSPENDED"
	LicStatusExpired   = "EXPIRED"
	LicStatusRevoked   = "REVOKED"

	ActivationActive       = "ACTIVE"
	ActivationDeactivated  = "DEACTIVATED"
	ActivationForceRevoked = "FORCE_REVOKED"

	EnvPhysical  = "PHYSICAL"
	EnvVM        = "VM"
	EnvContainer = "CONTAINER"
)

type Product struct {
	ID          string    `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	DefaultAlg  string    `json:"default_alg"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ProductKey struct {
	ID              string     `json:"id"`
	ProductID       string     `json:"product_id"`
	KID             string     `json:"kid"`
	Algorithm       string     `json:"algorithm"`
	PublicKeyPEM    string     `json:"public_key_pem"`
	PublicKeyRawB64 string     `json:"public_key_raw_b64"`
	KMSKeyRef       string     `json:"-"` // Never expose encrypted private key material in API responses
	Status          string     `json:"status"`
	ActivatedAt     time.Time  `json:"activated_at"`
	RotatedAt       *time.Time `json:"rotated_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

type ProductFeature struct {
	ID           string    `json:"id"`
	ProductID    string    `json:"product_id"`
	FeatureKey   string    `json:"feature_key"`
	DisplayName  string    `json:"display_name"`
	ValueType    string    `json:"value_type"` // BOOLEAN / INTEGER
	DefaultValue any       `json:"default_value"`
	Description  string    `json:"description"`
	CreatedAt    time.Time `json:"created_at"`
}

type LicensePolicy struct {
	ID               string           `json:"id"`
	ProductID        string           `json:"product_id"`
	Code             string           `json:"code"`
	Name             string           `json:"name"`
	Edition          string           `json:"edition"`
	DefaultMode      string           `json:"default_mode"`
	DurationDays     *int             `json:"duration_days,omitempty"`
	MaintenanceDays  *int             `json:"maintenance_days,omitempty"`
	GracePeriodSec   int              `json:"grace_period_sec"`
	MaxActivations   int              `json:"max_activations"`
	RehostLimit      int              `json:"rehost_limit"`
	FPThreshold      int              `json:"fp_threshold"`
	FeaturesTemplate map[string]bool  `json:"features_template"`
	QuotasTemplate   map[string]int64 `json:"quotas_template"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

type Customer struct {
	ID           string    `json:"id"`
	Code         string    `json:"code"`
	Name         string    `json:"name"`
	ContactName  string    `json:"contact_name"`
	ContactEmail string    `json:"contact_email"`
	ContactPhone string    `json:"contact_phone"`
	Tags         []string  `json:"tags"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type BindingConfig struct {
	Type        string `json:"type"` // NODE_LOCKED
	FPAlgorithm string `json:"fp_algorithm"`
	FPThreshold int    `json:"fp_threshold"`
	Env         string `json:"env,omitempty"`
}

type License struct {
	ID                 string           `json:"id"`
	LicNo              string           `json:"lic_no"`
	LicenseKeyHash     string           `json:"-"`
	LicenseKeyPrefix   string           `json:"license_key_prefix"`
	ProductID          string           `json:"product_id"`
	ProductCode        string           `json:"product_code,omitempty"`
	CustomerID         string           `json:"customer_id"`
	CustomerName       string           `json:"customer_name,omitempty"`
	PolicyID           *string          `json:"policy_id,omitempty"`
	Edition            string           `json:"edition"`
	Mode               string           `json:"mode"`
	Status             string           `json:"status"`
	IssuedAt           *time.Time       `json:"issued_at,omitempty"`
	NotBeforeAt        time.Time        `json:"not_before_at"`
	ExpiresAt          *time.Time       `json:"expires_at,omitempty"`
	MaintenanceUntil   *time.Time       `json:"maintenance_until,omitempty"`
	GracePeriodSec     int              `json:"grace_period_sec"`
	MaxActivations     int              `json:"max_activations"`
	CurrentActivations int              `json:"current_activations"`
	RehostLimit        int              `json:"rehost_limit"`
	RehostCount        int              `json:"rehost_count"`
	Features           map[string]bool  `json:"features"`
	Quotas             map[string]int64 `json:"quotas"`
	BindingConfig      BindingConfig    `json:"binding_config"`
	Revision           int              `json:"revision"`
	Version            int              `json:"version"`
	Remark             string           `json:"remark"`
	CreatedBy          *string          `json:"created_by,omitempty"`
	CreatedAt          time.Time        `json:"created_at"`
	UpdatedAt          time.Time        `json:"updated_at"`
}

type FingerprintFactors struct {
	BoardUUID  string   `json:"board_uuid"`
	DiskSerial string   `json:"disk_serial"`
	CPUSig     string   `json:"cpu_sig"`
	MACSet     []string `json:"mac_set"`
	VMUUID     string   `json:"vm_uuid,omitempty"`
	MachineID  string   `json:"machine_id,omitempty"`
}

type LicenseActivation struct {
	ID                    string             `json:"id"`
	LicenseID             string             `json:"license_id"`
	DeviceFingerprintHash string             `json:"device_fingerprint_hash"`
	FPFactors             FingerprintFactors `json:"fp_factors"`
	Env                   string             `json:"env"`
	Hostname              string             `json:"hostname"`
	OSInfo                string             `json:"os_info"`
	AppVersion            string             `json:"app_version"`
	SDKVersion            string             `json:"sdk_version"`
	LastIP                string             `json:"last_ip"`
	Status                string             `json:"status"`
	ActivatedAt           time.Time          `json:"activated_at"`
	LastHeartbeatAt       time.Time          `json:"last_heartbeat_at"`
	DeactivatedAt         *time.Time         `json:"deactivated_at,omitempty"`
	DeactivationReceipt   string             `json:"deactivation_receipt,omitempty"`
}

type LicenseArtifact struct {
	ID            string         `json:"id"`
	LicenseID     string         `json:"license_id"`
	Revision      int            `json:"revision"`
	ArtifactType  string         `json:"artifact_type"` // OFFLINE_CERT / ONLINE_LEASE
	KID           string         `json:"kid"`
	Algorithm     string         `json:"algorithm"`
	Payload       LicensePayload `json:"payload"`
	SignedToken   string         `json:"signed_token"`
	PayloadSHA256 string         `json:"payload_sha256"`
	IssuedBy      *string        `json:"issued_by,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
}

type RevocationEntry struct {
	RevocationSeq int64     `json:"revocation_seq"`
	LicenseID     string    `json:"license_id"`
	ActivationID  *string   `json:"activation_id,omitempty"`
	Reason        string    `json:"reason"`
	RevokedBy     string    `json:"revoked_by"`
	RevokedAt     time.Time `json:"revoked_at"`
}

type AuditLog struct {
	ID           int64     `json:"id"`
	EventTime    time.Time `json:"event_time"`
	ActorType    string    `json:"actor_type"`
	ActorID      string    `json:"actor_id"`
	Action       string    `json:"action"`
	ResourceType string    `json:"resource_type"`
	ResourceID   string    `json:"resource_id"`
	ClientIP     string    `json:"client_ip"`
	TraceID      string    `json:"trace_id"`
	BeforeState  any       `json:"before_state,omitempty"`
	AfterState   any       `json:"after_state,omitempty"`
	EntryHash    string    `json:"entry_hash"`
}

type SysRole struct {
	ID          string   `json:"id"`
	Code        string   `json:"code"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

type SysUser struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	PasswordHash string     `json:"-"`
	RoleID       string     `json:"role_id"`
	RoleCode     string     `json:"role_code"`
	Status       string     `json:"status"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// --- License Certificate / Lease Payload Structures ---

type PayloadCustomer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type PayloadProduct struct {
	Code    string `json:"code"`
	Edition string `json:"edition"`
}

type PayloadBinding struct {
	Type           string             `json:"type"`
	MaxActivations int                `json:"max_activations"`
	ActivationID   string             `json:"activation_id,omitempty"`
	FPAlgorithm    string             `json:"fp_algorithm"`
	FPThreshold    int                `json:"fp_threshold"`
	FPFactors      FingerprintFactors `json:"fp_factors"`
	Env            string             `json:"env"`
}

type LicensePayload struct {
	SchemaVersion    string           `json:"schema_version"`
	LicID            string           `json:"lic_id"`
	Revision         int              `json:"revision"`
	KID              string           `json:"kid"`
	Alg              string           `json:"alg"`
	Iss              string           `json:"iss"`
	Iat              int64            `json:"iat"`
	Nbf              int64            `json:"nbf"`
	Exp              *int64           `json:"exp"`
	LeaseExp         *int64           `json:"lease_exp,omitempty"`
	MaintenanceUntil *int64           `json:"maintenance_until"`
	GracePeriodSec   int              `json:"grace_period_sec"`
	Mode             string           `json:"mode"`
	Customer         PayloadCustomer  `json:"customer"`
	Product          PayloadProduct   `json:"product"`
	Binding          PayloadBinding   `json:"binding"`
	Features         map[string]bool  `json:"features"`
	Quotas           map[string]int64 `json:"quotas"`
	RevocationSeq    int64            `json:"revocation_seq"`
	Nonce            string           `json:"nonce,omitempty"`
}

// SignedEnvelope wraps every /api/v1/client/* response so MITM/Mock servers cannot forge responses.
type SignedEnvelope struct {
	EnvelopeVersion string `json:"envelope_version"`
	Code            string `json:"code"`
	Message         string `json:"message,omitempty"`
	ServerTime      int64  `json:"server_time"`
	Nonce           string `json:"nonce"`
	PayloadB64      string `json:"payload_b64"`
	EnvelopeAlg     string `json:"envelope_alg"`
	EnvelopeKID     string `json:"envelope_kid"`
	EnvelopeSig     string `json:"envelope_sig"`
}

// --- Offline Machine Request & Deactivation Receipt ---

type MachineRequest struct {
	SchemaVersion string             `json:"schema_version"`
	ProductCode   string             `json:"product_code"`
	AppVersion    string             `json:"app_version"`
	SDKVersion    string             `json:"sdk_version"`
	Hostname      string             `json:"hostname"`
	OSInfo        string             `json:"os_info"`
	Env           string             `json:"env"`
	FPAlgorithm   string             `json:"fp_algorithm"`
	FPFactors     FingerprintFactors `json:"fp_factors"`
	GeneratedAt   int64              `json:"generated_at"`
}

type DeactivationReceipt struct {
	SchemaVersion  string             `json:"schema_version"`
	LicID          string             `json:"lic_id"`
	ActivationID   string             `json:"activation_id"`
	ProductCode    string             `json:"product_code"`
	Env            string             `json:"env"`
	FPFactors      FingerprintFactors `json:"fp_factors"`
	HighWaterMark  int64              `json:"high_water_mark"`
	DeactivatedAt  int64              `json:"deactivated_at"`
	ReceiptDigest  string             `json:"receipt_digest"`
}

// --- Client API Request/Response Models ---

type DeviceInput struct {
	Hostname    string             `json:"hostname"`
	OS          string             `json:"os"`
	Env         string             `json:"env"`
	FPAlgorithm string             `json:"fp_algorithm"`
	FPFactors   FingerprintFactors `json:"fp_factors"`
}

type ActivateRequest struct {
	LicenseKey  string      `json:"license_key" binding:"required"`
	ProductCode string      `json:"product_code" binding:"required"`
	AppVersion  string      `json:"app_version"`
	SDKVersion  string      `json:"sdk_version"`
	Nonce       string      `json:"nonce" binding:"required"`
	Device      DeviceInput `json:"device" binding:"required"`
}

type ActivateResponseData struct {
	LicID            string `json:"lic_id"`
	ActivationID     string `json:"activation_id"`
	SignedLease      string `json:"signed_lease"`
	NextHeartbeatSec int    `json:"next_heartbeat_sec"`
}

type HeartbeatRequest struct {
	LicID        string             `json:"lic_id" binding:"required"`
	ActivationID string             `json:"activation_id" binding:"required"`
	ProductCode  string             `json:"product_code" binding:"required"`
	Revision     int                `json:"revision"`
	AppVersion   string             `json:"app_version"`
	SDKVersion   string             `json:"sdk_version"`
	Env          string             `json:"env"`
	Nonce        string             `json:"nonce" binding:"required"`
	FPFactors    FingerprintFactors `json:"fp_factors" binding:"required"`
}

type HeartbeatResponseData struct {
	LicID            string `json:"lic_id"`
	ActivationID     string `json:"activation_id"`
	SignedLease      string `json:"signed_lease"`
	RevocationSeq    int64  `json:"revocation_seq"`
	NextHeartbeatSec int    `json:"next_heartbeat_sec"`
}

type DeactivateRequest struct {
	LicID        string             `json:"lic_id" binding:"required"`
	ActivationID string             `json:"activation_id" binding:"required"`
	ProductCode  string             `json:"product_code" binding:"required"`
	Env          string             `json:"env"`
	Nonce        string             `json:"nonce" binding:"required"`
	FPFactors    FingerprintFactors `json:"fp_factors" binding:"required"`
}

type ValidateRequest struct {
	LicenseKey  string `json:"license_key" binding:"required"`
	ProductCode string `json:"product_code" binding:"required"`
	Nonce       string `json:"nonce" binding:"required"`
}

type DashboardMetrics struct {
	TotalProducts       int            `json:"total_products"`
	TotalCustomers      int            `json:"total_customers"`
	TotalLicenses       int            `json:"total_licenses"`
	ActiveLicenses      int            `json:"active_licenses"`
	ExpiringSoonCount   int            `json:"expiring_soon_count"`
	RevokedLicenses     int            `json:"revoked_licenses"`
	ActiveDevices       int            `json:"active_devices"`
	StatusBreakdown     map[string]int `json:"status_breakdown"`
	ExpiringSoonList    []License      `json:"expiring_soon_list"`
	RecentAuditLogs     []AuditLog     `json:"recent_audit_logs"`
}
