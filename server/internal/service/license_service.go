package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/licenguard/server/internal/config"
	"github.com/licenguard/server/internal/crypto"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/store"
)

type LicenseService struct {
	cfg    config.Config
	store  store.Store
	cache  store.CacheLocker
	crypto crypto.CryptoProvider
}

func NewLicenseService(cfg config.Config, s store.Store, c store.CacheLocker, cp crypto.CryptoProvider) *LicenseService {
	return &LicenseService{cfg: cfg, store: s, cache: c, crypto: cp}
}

type CreatePolicyInput struct {
	ProductID        string           `json:"product_id" binding:"required"`
	Code             string           `json:"code" binding:"required"`
	Name             string           `json:"name" binding:"required"`
	Edition          string           `json:"edition" binding:"required"`
	DefaultMode      string           `json:"default_mode"`
	DurationDays     *int             `json:"duration_days"`
	MaintenanceDays  *int             `json:"maintenance_days"`
	GracePeriodSec   int              `json:"grace_period_sec"`
	MaxActivations   int              `json:"max_activations"`
	RehostLimit      int              `json:"rehost_limit"`
	FPThreshold      int              `json:"fp_threshold"`
	FeaturesTemplate map[string]bool  `json:"features_template"`
	QuotasTemplate   map[string]int64 `json:"quotas_template"`
}

func (s *LicenseService) CreatePolicy(ctx context.Context, in CreatePolicyInput) (*domain.LicensePolicy, error) {
	if _, err := s.store.GetProductByID(ctx, in.ProductID); err != nil {
		return nil, err
	}
	mode := strings.ToUpper(in.DefaultMode)
	if mode == "" {
		mode = domain.ModeHybrid
	}
	if in.MaxActivations <= 0 {
		in.MaxActivations = 1
	}
	if in.FPThreshold <= 0 {
		in.FPThreshold = 70
	}
	if in.GracePeriodSec == 0 && mode == domain.ModeHybrid {
		in.GracePeriodSec = 7 * 24 * 3600
	}
	now := time.Now().UTC()
	pol := domain.LicensePolicy{
		ID:               uuid.NewString(),
		ProductID:        in.ProductID,
		Code:             strings.ToUpper(strings.TrimSpace(in.Code)),
		Name:             strings.TrimSpace(in.Name),
		Edition:          strings.ToUpper(strings.TrimSpace(in.Edition)),
		DefaultMode:      mode,
		DurationDays:     in.DurationDays,
		MaintenanceDays:  in.MaintenanceDays,
		GracePeriodSec:   in.GracePeriodSec,
		MaxActivations:   in.MaxActivations,
		RehostLimit:      in.RehostLimit,
		FPThreshold:      in.FPThreshold,
		FeaturesTemplate: nonNilBoolMap(in.FeaturesTemplate),
		QuotasTemplate:   nonNilIntMap(in.QuotasTemplate),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.store.CreatePolicy(ctx, pol); err != nil {
		return nil, err
	}
	return &pol, nil
}

func (s *LicenseService) ListPolicies(ctx context.Context, productID string) ([]domain.LicensePolicy, error) {
	return s.store.ListPolicies(ctx, productID)
}

type CreateCustomerInput struct {
	Code         string   `json:"code" binding:"required"`
	Name         string   `json:"name" binding:"required"`
	ContactName  string   `json:"contact_name"`
	ContactEmail string   `json:"contact_email"`
	ContactPhone string   `json:"contact_phone"`
	Tags         []string `json:"tags"`
}

func (s *LicenseService) CreateCustomer(ctx context.Context, in CreateCustomerInput) (*domain.Customer, error) {
	now := time.Now().UTC()
	tags := in.Tags
	if tags == nil {
		tags = []string{}
	}
	c := domain.Customer{
		ID:           uuid.NewString(),
		Code:         strings.ToUpper(strings.TrimSpace(in.Code)),
		Name:         strings.TrimSpace(in.Name),
		ContactName:  in.ContactName,
		ContactEmail: in.ContactEmail,
		ContactPhone: in.ContactPhone,
		Tags:         tags,
		Status:       "ACTIVE",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.store.CreateCustomer(ctx, c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *LicenseService) ListCustomers(ctx context.Context) ([]domain.Customer, error) {
	return s.store.ListCustomers(ctx)
}

type CreateLicenseInput struct {
	ProductID        string           `json:"product_id" binding:"required"`
	CustomerID       string           `json:"customer_id" binding:"required"`
	PolicyID         *string          `json:"policy_id"`
	Edition          string           `json:"edition"`
	Mode             string           `json:"mode"` // ONLINE / HYBRID / OFFLINE
	ExpiresAt        *time.Time       `json:"expires_at"`
	DurationDays     *int             `json:"duration_days"`
	MaintenanceUntil *time.Time       `json:"maintenance_until"`
	MaintenanceDays  *int             `json:"maintenance_days"`
	GracePeriodSec   *int             `json:"grace_period_sec"`
	MaxActivations   int              `json:"max_activations"`
	RehostLimit      int              `json:"rehost_limit"`
	FPThreshold      int              `json:"fp_threshold"`
	Features         map[string]bool  `json:"features"`
	Quotas           map[string]int64 `json:"quotas"`
	Remark           string           `json:"remark"`
}

type CreateLicenseResult struct {
	License         domain.License `json:"license"`
	PlainLicenseKey string         `json:"plain_license_key"` // Returned once at creation
}

func (s *LicenseService) CreateLicense(ctx context.Context, actorID, ip, traceID string, in CreateLicenseInput) (*CreateLicenseResult, error) {
	prod, err := s.store.GetProductByID(ctx, in.ProductID)
	if err != nil {
		return nil, err
	}
	cust, err := s.store.GetCustomerByID(ctx, in.CustomerID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	mode := strings.ToUpper(strings.TrimSpace(in.Mode))
	edition := strings.ToUpper(strings.TrimSpace(in.Edition))
	graceSec := 7 * 24 * 3600
	if mode == domain.ModeOffline {
		graceSec = 0
	}
	maxAct := in.MaxActivations
	rehostLimit := in.RehostLimit
	fpThreshold := in.FPThreshold
	features := nonNilBoolMap(in.Features)
	quotas := nonNilIntMap(in.Quotas)

	if in.PolicyID != nil && *in.PolicyID != "" {
		pol, err := s.store.GetPolicyByID(ctx, *in.PolicyID)
		if err != nil {
			return nil, err
		}
		if mode == "" {
			mode = pol.DefaultMode
		}
		if edition == "" {
			edition = pol.Edition
		}
		if in.GracePeriodSec == nil {
			graceSec = pol.GracePeriodSec
		}
		if maxAct <= 0 {
			maxAct = pol.MaxActivations
		}
		if rehostLimit <= 0 {
			rehostLimit = pol.RehostLimit
		}
		if fpThreshold <= 0 {
			fpThreshold = pol.FPThreshold
		}
		if len(features) == 0 {
			features = nonNilBoolMap(pol.FeaturesTemplate)
		}
		if len(quotas) == 0 {
			quotas = nonNilIntMap(pol.QuotasTemplate)
		}
		if in.ExpiresAt == nil && in.DurationDays == nil && pol.DurationDays != nil {
			exp := now.Add(time.Duration(*pol.DurationDays) * 24 * time.Hour)
			in.ExpiresAt = &exp
		}
		if in.MaintenanceUntil == nil && in.MaintenanceDays == nil && pol.MaintenanceDays != nil {
			m := now.Add(time.Duration(*pol.MaintenanceDays) * 24 * time.Hour)
			in.MaintenanceUntil = &m
		}
	}

	if mode == "" {
		mode = domain.ModeHybrid
	}
	if edition == "" {
		edition = "STANDARD"
	}
	if in.GracePeriodSec != nil {
		graceSec = *in.GracePeriodSec
	}
	if maxAct <= 0 {
		maxAct = 1
	}
	if rehostLimit < 0 {
		rehostLimit = 0
	}
	if fpThreshold <= 0 {
		fpThreshold = 70
	}

	expiresAt := in.ExpiresAt
	if expiresAt == nil && in.DurationDays != nil && *in.DurationDays > 0 {
		t := now.Add(time.Duration(*in.DurationDays) * 24 * time.Hour)
		expiresAt = &t
	}
	maintUntil := in.MaintenanceUntil
	if maintUntil == nil && in.MaintenanceDays != nil && *in.MaintenanceDays > 0 {
		t := now.Add(time.Duration(*in.MaintenanceDays) * 24 * time.Hour)
		maintUntil = &t
	}

	plainKey := generateFormattedLicenseKey(prod.Code)
	keyHash := HashLicenseKey(plainKey)
	prefix := plainKey
	if len(prefix) > 14 {
		prefix = prefix[:14] + "****"
	}

	licID := uuid.NewString()
	licNo := fmt.Sprintf("LIC-%s-%s", now.Format("20060102"), strings.ToUpper(uuid.NewString()[:6]))
	lic := domain.License{
		ID:                 licID,
		LicNo:              licNo,
		LicenseKeyHash:     keyHash,
		LicenseKeyPrefix:   prefix,
		ProductID:          prod.ID,
		ProductCode:        prod.Code,
		CustomerID:         cust.ID,
		CustomerName:       cust.Name,
		PolicyID:           in.PolicyID,
		Edition:            edition,
		Mode:               mode,
		Status:             domain.LicStatusIssued,
		IssuedAt:           &now,
		NotBeforeAt:        now,
		ExpiresAt:          expiresAt,
		MaintenanceUntil:   maintUntil,
		GracePeriodSec:     graceSec,
		MaxActivations:     maxAct,
		CurrentActivations: 0,
		RehostLimit:        rehostLimit,
		RehostCount:        0,
		Features:           features,
		Quotas:             quotas,
		BindingConfig: domain.BindingConfig{
			Type:        "NODE_LOCKED",
			FPAlgorithm: "V2_WEIGHTED",
			FPThreshold: fpThreshold,
		},
		Revision:  1,
		Version:   1,
		Remark:    in.Remark,
		CreatedBy: &actorID,
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err := s.store.CreateLicense(ctx, lic); err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "LICENSE_ISSUED",
		ResourceType: "LICENSE",
		ResourceID:   lic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"lic_no": lic.LicNo, "mode": lic.Mode, "edition": lic.Edition, "max_activations": lic.MaxActivations},
	})
	return &CreateLicenseResult{License: lic, PlainLicenseKey: plainKey}, nil
}

func (s *LicenseService) ListLicenses(ctx context.Context, status, productID string) ([]domain.License, error) {
	return s.store.ListLicenses(ctx, status, productID)
}

func (s *LicenseService) ResetLicenseKey(ctx context.Context, actorID, ip, traceID, licID string) (*CreateLicenseResult, error) {
	lic, err := s.store.GetLicenseByID(ctx, licID)
	if err != nil {
		return nil, err
	}
	if lic.Status == domain.LicStatusRevoked {
		return nil, domain.NewAppError(409, domain.ErrCodeLicRevoked, "cannot reset key for a revoked license")
	}
	prod, err := s.store.GetProductByID(ctx, lic.ProductID)
	if err != nil {
		return nil, err
	}

	plainKey := generateFormattedLicenseKey(prod.Code)
	keyHash := HashLicenseKey(plainKey)
	prefix := plainKey
	if len(prefix) > 14 {
		prefix = prefix[:14] + "****"
	}

	oldPrefix := lic.LicenseKeyPrefix
	lic.LicenseKeyHash = keyHash
	lic.LicenseKeyPrefix = prefix
	lic.UpdatedAt = time.Now().UTC()

	if err := s.store.UpdateLicense(ctx, *lic); err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "LICENSE_KEY_RESET",
		ResourceType: "LICENSE",
		ResourceID:   lic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		BeforeState:  map[string]any{"license_key_prefix": oldPrefix},
		AfterState:   map[string]any{"license_key_prefix": prefix},
	})
	return &CreateLicenseResult{License: *lic, PlainLicenseKey: plainKey}, nil
}

func (s *LicenseService) GetLicenseDetail(ctx context.Context, id string) (*domain.License, error) {
	return s.store.GetLicenseByID(ctx, id)
}

type RenewLicenseInput struct {
	ExpiresAt        *time.Time `json:"expires_at"`
	MaintenanceUntil *time.Time `json:"maintenance_until"`
	ExtendDays       *int       `json:"extend_days"`
}

func (s *LicenseService) RenewLicense(ctx context.Context, actorID, ip, traceID, id string, in RenewLicenseInput) (*domain.License, error) {
	lic, err := s.store.GetLicenseByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if lic.Status == domain.LicStatusRevoked {
		return nil, domain.NewAppError(400, domain.ErrCodeLicRevoked, "cannot renew revoked license")
	}
	before := map[string]any{"expires_at": lic.ExpiresAt, "maintenance_until": lic.MaintenanceUntil, "revision": lic.Revision}
	if in.ExpiresAt != nil {
		lic.ExpiresAt = in.ExpiresAt
	} else if in.ExtendDays != nil && *in.ExtendDays > 0 {
		base := time.Now().UTC()
		if lic.ExpiresAt != nil && lic.ExpiresAt.After(base) {
			base = *lic.ExpiresAt
		}
		next := base.Add(time.Duration(*in.ExtendDays) * 24 * time.Hour)
		lic.ExpiresAt = &next
	}
	if in.MaintenanceUntil != nil {
		lic.MaintenanceUntil = in.MaintenanceUntil
	}
	if lic.Status == domain.LicStatusExpired {
		lic.Status = domain.LicStatusActive
	}
	lic.Revision++
	lic.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateLicense(ctx, *lic); err != nil {
		return nil, err
	}
	updated, _ := s.store.GetLicenseByID(ctx, id)
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "LICENSE_RENEWED",
		ResourceType: "LICENSE",
		ResourceID:   lic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		BeforeState:  before,
		AfterState:   map[string]any{"expires_at": lic.ExpiresAt, "maintenance_until": lic.MaintenanceUntil, "revision": lic.Revision},
	})
	return updated, nil
}

type UpdateEntitlementsInput struct {
	Features       map[string]bool  `json:"features"`
	Quotas         map[string]int64 `json:"quotas"`
	MaxActivations *int             `json:"max_activations"`
	RehostLimit    *int             `json:"rehost_limit"`
}

func (s *LicenseService) UpdateEntitlements(ctx context.Context, actorID, ip, traceID, id string, in UpdateEntitlementsInput) (*domain.License, error) {
	lic, err := s.store.GetLicenseByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if lic.Status == domain.LicStatusRevoked {
		return nil, domain.NewAppError(400, domain.ErrCodeLicRevoked, "cannot modify revoked license")
	}
	before := map[string]any{"features": lic.Features, "quotas": lic.Quotas, "max_activations": lic.MaxActivations}
	if in.Features != nil {
		lic.Features = in.Features
	}
	if in.Quotas != nil {
		lic.Quotas = in.Quotas
	}
	if in.MaxActivations != nil && *in.MaxActivations >= lic.CurrentActivations {
		lic.MaxActivations = *in.MaxActivations
	}
	if in.RehostLimit != nil && *in.RehostLimit >= 0 {
		lic.RehostLimit = *in.RehostLimit
	}
	lic.Revision++
	lic.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateLicense(ctx, *lic); err != nil {
		return nil, err
	}
	updated, _ := s.store.GetLicenseByID(ctx, id)
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "LICENSE_ENTITLEMENTS_UPDATED",
		ResourceType: "LICENSE",
		ResourceID:   lic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		BeforeState:  before,
		AfterState:   map[string]any{"features": lic.Features, "quotas": lic.Quotas, "max_activations": lic.MaxActivations, "revision": lic.Revision},
	})
	return updated, nil
}

func (s *LicenseService) ChangeStatus(ctx context.Context, actorID, ip, traceID, id, targetStatus, reason string) (*domain.License, error) {
	lic, err := s.store.GetLicenseByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if lic.Status == domain.LicStatusRevoked {
		return nil, domain.NewAppError(400, domain.ErrCodeLicRevoked, "license is already revoked")
	}
	beforeStatus := lic.Status
	lic.Status = targetStatus
	lic.Revision++
	lic.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateLicense(ctx, *lic); err != nil {
		return nil, err
	}
	if targetStatus == domain.LicStatusRevoked {
		seq, err := s.store.AddRevocation(ctx, domain.RevocationEntry{
			LicenseID: lic.ID,
			Reason:    reason,
			RevokedBy: actorID,
			RevokedAt: time.Now().UTC(),
		})
		if err == nil {
			_ = s.cache.MarkRevoked(ctx, lic.ID, seq)
		}
	}
	updated, _ := s.store.GetLicenseByID(ctx, id)
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "LICENSE_STATUS_" + targetStatus,
		ResourceType: "LICENSE",
		ResourceID:   lic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		BeforeState:  map[string]any{"status": beforeStatus},
		AfterState:   map[string]any{"status": targetStatus, "reason": reason},
	})
	return updated, nil
}

type OfflineIssueInput struct {
	LicenseID      string `json:"license_id" binding:"required"`
	MachineRequest string `json:"machine_request" binding:"required"` // JSON string of MachineRequest
}

type OfflineIssueResult struct {
	Artifact       domain.LicenseArtifact `json:"artifact"`
	LicensePEM     string                 `json:"license_pem"`
	ActivationID   string                 `json:"activation_id"`
}

// IssueOfflineCertificate parses a client's .req JSON, reserves/matches a seat, and signs an offline .lic PEM.
func (s *LicenseService) IssueOfflineCertificate(ctx context.Context, actorID, ip, traceID string, in OfflineIssueInput) (*OfflineIssueResult, error) {
	var req domain.MachineRequest
	if err := json.Unmarshal([]byte(in.MachineRequest), &req); err != nil {
		return nil, domain.ErrBadRequest("invalid machine_request JSON: " + err.Error())
	}
	lic, err := s.store.GetLicenseByID(ctx, in.LicenseID)
	if err != nil {
		return nil, err
	}
	if lic.Status == domain.LicStatusRevoked || lic.Status == domain.LicStatusSuspended {
		return nil, domain.NewAppError(403, domain.ErrCodeLicRevoked, "license status does not allow offline issuance: "+lic.Status)
	}
	prod, err := s.store.GetProductByID(ctx, lic.ProductID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(req.ProductCode, prod.Code) {
		return nil, domain.ErrBadRequest("machine_request product_code mismatch")
	}
	cust, err := s.store.GetCustomerByID(ctx, lic.CustomerID)
	if err != nil {
		return nil, err
	}
	activeKey, err := s.store.GetActiveProductKey(ctx, prod.ID)
	if err != nil {
		return nil, err
	}

	env := req.Env
	if env == "" {
		env = domain.EnvPhysical
	}
	fpAlg := req.FPAlgorithm
	if fpAlg == "" {
		fpAlg = "V2_WEIGHTED"
	}

	// Match existing active seat or allocate new seat
	unlock, _, _ := s.cache.AcquireLock(ctx, "activate:"+lic.ID, 10*time.Second)
	defer unlock()

	// Reload fresh license inside lock
	lic, err = s.store.GetLicenseByID(ctx, in.LicenseID)
	if err != nil {
		return nil, err
	}
	existingActs, err := s.store.ListActivationsByLicense(ctx, lic.ID)
	if err != nil {
		return nil, err
	}

	var matchedAct *domain.LicenseActivation
	threshold := lic.BindingConfig.FPThreshold
	if threshold <= 0 {
		threshold = 70
	}
	for i := range existingActs {
		a := &existingActs[i]
		if a.Status != domain.ActivationActive {
			continue
		}
		if crypto.MatchFingerprintScore(env, a.FPFactors, req.FPFactors) >= threshold {
			matchedAct = a
			break
		}
	}

	now := time.Now().UTC()
	var act domain.LicenseActivation
	isNewSeat := false
	if matchedAct != nil {
		act = *matchedAct
		act.FPFactors = req.FPFactors
		act.Hostname = req.Hostname
		act.OSInfo = req.OSInfo
		act.AppVersion = req.AppVersion
		act.SDKVersion = req.SDKVersion
		act.LastHeartbeatAt = now
	} else {
		isNewSeat = true
		act = domain.LicenseActivation{
			ID:                    uuid.NewString(),
			LicenseID:             lic.ID,
			DeviceFingerprintHash: crypto.ComputeDeviceAnchorHash(env, req.FPFactors),
			FPFactors:             req.FPFactors,
			Env:                   env,
			Hostname:              req.Hostname,
			OSInfo:                req.OSInfo,
			AppVersion:            req.AppVersion,
			SDKVersion:            req.SDKVersion,
			LastIP:                ip,
			Status:                domain.ActivationActive,
			ActivatedAt:           now,
			LastHeartbeatAt:       now,
		}
	}

	updatedLic, err := s.store.UpsertActivationAndIncrementSeat(ctx, lic.ID, lic.Version, act, isNewSeat)
	if err != nil {
		return nil, err
	}
	maxRevSeq, _ := s.store.GetMaxRevocationSeq(ctx)

	var expPtr *int64
	if updatedLic.ExpiresAt != nil {
		v := updatedLic.ExpiresAt.Unix()
		expPtr = &v
	}
	var maintPtr *int64
	if updatedLic.MaintenanceUntil != nil {
		v := updatedLic.MaintenanceUntil.Unix()
		maintPtr = &v
	}

	payload := domain.LicensePayload{
		SchemaVersion:    "1.0",
		LicID:            updatedLic.ID,
		Revision:         updatedLic.Revision,
		KID:              activeKey.KID,
		Alg:              activeKey.Algorithm,
		Iss:              s.cfg.Issuer,
		Iat:              now.Unix(),
		Nbf:              updatedLic.NotBeforeAt.Unix(),
		Exp:              expPtr,
		MaintenanceUntil: maintPtr,
		GracePeriodSec:   updatedLic.GracePeriodSec,
		Mode:             domain.ModeOffline,
		Customer:         domain.PayloadCustomer{ID: cust.ID, Name: cust.Name},
		Product:          domain.PayloadProduct{Code: prod.Code, Edition: updatedLic.Edition},
		Binding: domain.PayloadBinding{
			Type:           "NODE_LOCKED",
			MaxActivations: updatedLic.MaxActivations,
			ActivationID:   act.ID,
			FPAlgorithm:    fpAlg,
			FPThreshold:    threshold,
			FPFactors:      req.FPFactors,
			Env:            env,
		},
		Features:      nonNilBoolMap(updatedLic.Features),
		Quotas:        nonNilIntMap(updatedLic.Quotas),
		RevocationSeq: maxRevSeq,
	}

	signedToken, _, sumHex, err := crypto.SignLicensePayload(s.crypto, activeKey.KMSKeyRef, payload)
	if err != nil {
		return nil, err
	}
	art := domain.LicenseArtifact{
		ID:            uuid.NewString(),
		LicenseID:     updatedLic.ID,
		Revision:      updatedLic.Revision,
		ArtifactType:  "OFFLINE_CERT",
		KID:           activeKey.KID,
		Algorithm:     activeKey.Algorithm,
		Payload:       payload,
		SignedToken:   signedToken,
		PayloadSHA256: sumHex,
		IssuedBy:      &actorID,
		CreatedAt:     now,
	}
	if err := s.store.SaveArtifact(ctx, art); err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "OFFLINE_CERT_ISSUED",
		ResourceType: "LICENSE",
		ResourceID:   updatedLic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"activation_id": act.ID, "hostname": req.Hostname, "kid": activeKey.KID, "revision": updatedLic.Revision},
	})
	return &OfflineIssueResult{
		Artifact:     art,
		LicensePEM:   crypto.WrapPEM(signedToken),
		ActivationID: act.ID,
	}, nil
}

// VerifyOfflineRehostReceipt verifies an offline deactivation receipt and releases the seat.
func (s *LicenseService) VerifyOfflineRehostReceipt(ctx context.Context, actorID, ip, traceID, licID, receiptJSON string) (*domain.License, error) {
	var rec domain.DeactivationReceipt
	if err := json.Unmarshal([]byte(receiptJSON), &rec); err != nil {
		return nil, domain.NewAppError(400, domain.ErrCodeInvalidReceipt, "invalid receipt JSON")
	}
	if rec.LicID != licID || rec.ActivationID == "" {
		return nil, domain.NewAppError(400, domain.ErrCodeInvalidReceipt, "receipt license_id or activation_id mismatch")
	}
	act, err := s.store.GetActivationByID(ctx, rec.ActivationID)
	if err != nil {
		return nil, err
	}
	if act.LicenseID != licID || act.Status != domain.ActivationActive {
		return nil, domain.NewAppError(400, domain.ErrCodeInvalidReceipt, "activation is not active for this license")
	}
	if crypto.MatchFingerprintScore(act.Env, act.FPFactors, rec.FPFactors) < 70 {
		return nil, domain.NewAppError(403, domain.ErrCodeFingerprintMismatch, "receipt device fingerprint mismatch")
	}
	lic, err := s.store.ReleaseActivationSeat(ctx, licID, act.ID, domain.ActivationDeactivated, receiptJSON, true)
	if err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "OFFLINE_REHOST_VERIFIED",
		ResourceType: "LICENSE",
		ResourceID:   licID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"released_activation_id": act.ID, "rehost_count": lic.RehostCount},
	})
	return lic, nil
}

func (s *LicenseService) ForceRevokeActivation(ctx context.Context, actorID, ip, traceID, actID string) (*domain.License, error) {
	act, err := s.store.GetActivationByID(ctx, actID)
	if err != nil {
		return nil, err
	}
	lic, err := s.store.ReleaseActivationSeat(ctx, act.LicenseID, act.ID, domain.ActivationForceRevoked, "FORCE_REVOKED_BY_ADMIN", false)
	if err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "ACTIVATION_FORCE_REVOKED",
		ResourceType: "ACTIVATION",
		ResourceID:   act.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"license_id": act.LicenseID, "hostname": act.Hostname},
	})
	return lic, nil
}

func (s *LicenseService) ListActivations(ctx context.Context, licID string) ([]domain.LicenseActivation, error) {
	return s.store.ListActivationsByLicense(ctx, licID)
}

func (s *LicenseService) ListArtifacts(ctx context.Context, licID string) ([]domain.LicenseArtifact, error) {
	return s.store.ListArtifactsByLicense(ctx, licID)
}

func (s *LicenseService) ListAuditLogs(ctx context.Context, resourceID string, limit int) ([]domain.AuditLog, error) {
	return s.store.ListAuditLogs(ctx, resourceID, limit)
}

func (s *LicenseService) GetDashboardMetrics(ctx context.Context) (*domain.DashboardMetrics, error) {
	return s.store.GetDashboardMetrics(ctx)
}

func HashLicenseKey(plainKey string) string {
	normalized := strings.ToUpper(strings.TrimSpace(plainKey))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func generateFormattedLicenseKey(productCode string) string {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	chars := make([]byte, 16)
	for i, b := range buf {
		chars[i] = alphabet[int(b)%len(alphabet)]
	}
	prefix := strings.ToUpper(strings.ReplaceAll(productCode, "-", ""))
	if len(prefix) > 5 {
		prefix = prefix[:5]
	}
	return fmt.Sprintf("LG-%s-%s-%s-%s-%s", prefix, string(chars[0:4]), string(chars[4:8]), string(chars[8:12]), string(chars[12:16]))
}

func nonNilBoolMap(m map[string]bool) map[string]bool {
	if m == nil {
		return map[string]bool{}
	}
	return m
}

func nonNilIntMap(m map[string]int64) map[string]int64 {
	if m == nil {
		return map[string]int64{}
	}
	return m
}
