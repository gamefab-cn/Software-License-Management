package store

import (
	"context"
	"time"

	"github.com/licenguard/server/internal/domain"
)

type HeartbeatBufferItem struct {
	ActivationID string
	Timestamp    time.Time
	IP           string
	AppVersion   string
	SDKVersion   string
}

// Store abstracts relational persistence (Memory or PostgreSQL).
type Store interface {
	// Users
	EnsureDefaultAdmin(ctx context.Context, username, email, passwordHash string) error
	GetUserByUsername(ctx context.Context, username string) (*domain.SysUser, error)
	UpdateUserLoginTime(ctx context.Context, userID string, t time.Time) error

	// Products & Keys & Features
	CreateProduct(ctx context.Context, p domain.Product, initialKey domain.ProductKey) error
	ListProducts(ctx context.Context) ([]domain.Product, error)
	GetProductByID(ctx context.Context, id string) (*domain.Product, error)
	GetProductByCode(ctx context.Context, code string) (*domain.Product, error)

	ListProductKeys(ctx context.Context, productID string) ([]domain.ProductKey, error)
	GetActiveProductKey(ctx context.Context, productID string) (*domain.ProductKey, error)
	RotateProductKey(ctx context.Context, productID string, newKey domain.ProductKey) error

	UpsertProductFeature(ctx context.Context, f domain.ProductFeature) error
	ListProductFeatures(ctx context.Context, productID string) ([]domain.ProductFeature, error)

	// Policies & Customers
	CreatePolicy(ctx context.Context, pol domain.LicensePolicy) error
	ListPolicies(ctx context.Context, productID string) ([]domain.LicensePolicy, error)
	GetPolicyByID(ctx context.Context, id string) (*domain.LicensePolicy, error)

	CreateCustomer(ctx context.Context, c domain.Customer) error
	ListCustomers(ctx context.Context) ([]domain.Customer, error)
	GetCustomerByID(ctx context.Context, id string) (*domain.Customer, error)

	// Licenses & Activations & Artifacts
	CreateLicense(ctx context.Context, lic domain.License) error
	ListLicenses(ctx context.Context, statusFilter, productIDFilter string) ([]domain.License, error)
	GetLicenseByID(ctx context.Context, id string) (*domain.License, error)
	GetLicenseByKeyHash(ctx context.Context, keyHash string) (*domain.License, error)
	UpdateLicense(ctx context.Context, lic domain.License) error

	// Transactional seat mutation
	UpsertActivationAndIncrementSeat(ctx context.Context, licID string, expectedVersion int, act domain.LicenseActivation, isNewSeat bool) (*domain.License, error)
	ReleaseActivationSeat(ctx context.Context, licID string, actID string, newStatus string, receipt string, incrementRehost bool) (*domain.License, error)

	ListActivationsByLicense(ctx context.Context, licID string) ([]domain.LicenseActivation, error)
	GetActivationByID(ctx context.Context, actID string) (*domain.LicenseActivation, error)
	BatchUpdateHeartbeat(ctx context.Context, items []HeartbeatBufferItem) error

	SaveArtifact(ctx context.Context, art domain.LicenseArtifact) error
	ListArtifactsByLicense(ctx context.Context, licID string) ([]domain.LicenseArtifact, error)

	// Revocation
	AddRevocation(ctx context.Context, entry domain.RevocationEntry) (int64, error)
	GetMaxRevocationSeq(ctx context.Context) (int64, error)
	IsLicenseRevoked(ctx context.Context, licID string) (bool, int64, error)

	// Audit & Metrics
	AppendAuditLog(ctx context.Context, log domain.AuditLog) error
	ListAuditLogs(ctx context.Context, resourceID string, limit int) ([]domain.AuditLog, error)
	GetDashboardMetrics(ctx context.Context) (*domain.DashboardMetrics, error)
}

// CacheLocker abstracts Redis (or in-memory fallback) for distributed locking, rate limiting, and heartbeat buffering.
type CacheLocker interface {
	AcquireLock(ctx context.Context, key string, ttl time.Duration) (unlock func(), acquired bool, err error)
	AllowRate(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
	PushHeartbeat(ctx context.Context, item HeartbeatBufferItem) error
	PopAllHeartbeats(ctx context.Context) ([]HeartbeatBufferItem, error)
	MarkRevoked(ctx context.Context, licenseID string, seq int64) error
	IsRevokedCached(ctx context.Context, licenseID string) (bool, int64, bool)
}
