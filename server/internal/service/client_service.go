package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/licenguard/server/internal/config"
	"github.com/licenguard/server/internal/crypto"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/store"
)

type ClientService struct {
	cfg    config.Config
	store  store.Store
	cache  store.CacheLocker
	crypto crypto.CryptoProvider
}

func NewClientService(cfg config.Config, s store.Store, c store.CacheLocker, cp crypto.CryptoProvider) *ClientService {
	return &ClientService{cfg: cfg, store: s, cache: c, crypto: cp}
}

func (s *ClientService) SignEnvelope(ctx context.Context, productCode, nonce, code, message string, data any) (*domain.SignedEnvelope, int) {
	now := time.Now().UTC().Unix()
	prod, err := s.store.GetProductByCode(ctx, strings.ToUpper(strings.TrimSpace(productCode)))
	if err == nil {
		if activeKey, kerr := s.store.GetActiveProductKey(ctx, prod.ID); kerr == nil {
			if env, serr := crypto.SignResponseEnvelope(s.crypto, activeKey.KMSKeyRef, activeKey.KID, now, nonce, code, message, data); serr == nil {
				return env, 200
			}
		}
	}
	return &domain.SignedEnvelope{
		EnvelopeVersion: "LG-ENV-1",
		Code:            code,
		Message:         message,
		ServerTime:      now,
		Nonce:           nonce,
	}, 200
}

func (s *ClientService) SignErrorEnvelope(ctx context.Context, productCode, nonce string, err error) (*domain.SignedEnvelope, int) {
	var appErr *domain.AppError
	if errors.As(err, &appErr) {
		env, _ := s.SignEnvelope(ctx, productCode, nonce, appErr.Code, appErr.Message, nil)
		return env, appErr.HTTPStatus
	}
	env, _ := s.SignEnvelope(ctx, productCode, nonce, domain.ErrCodeInternal, err.Error(), nil)
	return env, 500
}

func (s *ClientService) Activate(ctx context.Context, ip, traceID string, req domain.ActivateRequest) (*domain.SignedEnvelope, int) {
	prodCode := strings.ToUpper(strings.TrimSpace(req.ProductCode))
	prod, err := s.store.GetProductByCode(ctx, prodCode)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	activeKey, err := s.store.GetActiveProductKey(ctx, prod.ID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	keyHash := HashLicenseKey(req.LicenseKey)
	lic, err := s.store.GetLicenseByKeyHash(ctx, keyHash)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	if lic.ProductID != prod.ID {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, domain.NewAppError(403, domain.ErrCodeLicNotFound, "license does not belong to product"))
	}

	unlock, _, _ := s.cache.AcquireLock(ctx, "activate:"+lic.ID, 10*time.Second)
	defer unlock()

	// Re-fetch inside distributed lock
	lic, err = s.store.GetLicenseByID(ctx, lic.ID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	if err := validateLicenseState(lic); err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	envType := req.Device.Env
	if envType == "" {
		envType = domain.EnvPhysical
	}
	fpAlg := req.Device.FPAlgorithm
	if fpAlg == "" {
		fpAlg = "V2_WEIGHTED"
	}
	threshold := lic.BindingConfig.FPThreshold
	if threshold <= 0 {
		threshold = 70
	}

	existingActs, err := s.store.ListActivationsByLicense(ctx, lic.ID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	var matched *domain.LicenseActivation
	for i := range existingActs {
		a := &existingActs[i]
		if a.Status != domain.ActivationActive {
			continue
		}
		if crypto.MatchFingerprintScore(envType, a.FPFactors, req.Device.FPFactors) >= threshold {
			matched = a
			break
		}
	}

	now := time.Now().UTC()
	var act domain.LicenseActivation
	isNewSeat := false
	if matched != nil {
		act = *matched
		act.FPFactors = req.Device.FPFactors
		act.Hostname = req.Device.Hostname
		act.OSInfo = req.Device.OS
		act.AppVersion = req.AppVersion
		act.SDKVersion = req.SDKVersion
		act.LastIP = ip
		act.LastHeartbeatAt = now
	} else {
		isNewSeat = true
		act = domain.LicenseActivation{
			ID:                    uuid.NewString(),
			LicenseID:             lic.ID,
			DeviceFingerprintHash: crypto.ComputeDeviceAnchorHash(envType, req.Device.FPFactors),
			FPFactors:             req.Device.FPFactors,
			Env:                   envType,
			Hostname:              req.Device.Hostname,
			OSInfo:                req.Device.OS,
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
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	cust, err := s.store.GetCustomerByID(ctx, updatedLic.CustomerID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	maxRevSeq, _ := s.store.GetMaxRevocationSeq(ctx)

	signedLease, err := s.buildAndSignLease(updatedLic, prod, cust, activeKey, act, req.Nonce, maxRevSeq, now)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "CLIENT_SDK",
		ActorID:      act.ID,
		Action:       "LICENSE_ACTIVATED",
		ResourceType: "LICENSE",
		ResourceID:   updatedLic.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"activation_id": act.ID, "hostname": act.Hostname, "is_new_seat": isNewSeat},
	})

	respData := domain.ActivateResponseData{
		LicID:            updatedLic.ID,
		ActivationID:     act.ID,
		SignedLease:      signedLease,
		NextHeartbeatSec: s.cfg.HeartbeatIntervalSec,
	}
	env, _ := s.SignEnvelope(ctx, prodCode, req.Nonce, domain.ErrCodeOK, "", respData)
	return env, 200
}

func (s *ClientService) Heartbeat(ctx context.Context, ip string, req domain.HeartbeatRequest) (*domain.SignedEnvelope, int) {
	prodCode := strings.ToUpper(strings.TrimSpace(req.ProductCode))
	prod, err := s.store.GetProductByCode(ctx, prodCode)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	activeKey, err := s.store.GetActiveProductKey(ctx, prod.ID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	// Fast check cached revocation first
	if revoked, _, hit := s.cache.IsRevokedCached(ctx, req.LicID); hit && revoked {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, domain.NewAppError(403, domain.ErrCodeLicRevoked, "license has been revoked"))
	}

	lic, err := s.store.GetLicenseByID(ctx, req.LicID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	if err := validateLicenseState(lic); err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	act, err := s.store.GetActivationByID(ctx, req.ActivationID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	if act.LicenseID != lic.ID || act.Status != domain.ActivationActive {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, domain.NewAppError(403, domain.ErrCodeLicRevoked, "device activation is no longer active"))
	}

	threshold := lic.BindingConfig.FPThreshold
	if threshold <= 0 {
		threshold = 70
	}
	envType := req.Env
	if envType == "" {
		envType = act.Env
	}
	if crypto.MatchFingerprintScore(envType, act.FPFactors, req.FPFactors) < threshold {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, domain.NewAppError(403, domain.ErrCodeFingerprintMismatch, "hardware fingerprint drift exceeded threshold"))
	}

	now := time.Now().UTC()
	// Buffer heartbeat into Redis/memory instead of immediate PostgreSQL write
	_ = s.cache.PushHeartbeat(ctx, store.HeartbeatBufferItem{
		ActivationID: act.ID,
		Timestamp:    now,
		IP:           ip,
		AppVersion:   req.AppVersion,
		SDKVersion:   req.SDKVersion,
	})

	cust, err := s.store.GetCustomerByID(ctx, lic.CustomerID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	maxRevSeq, _ := s.store.GetMaxRevocationSeq(ctx)
	signedLease, err := s.buildAndSignLease(lic, prod, cust, activeKey, *act, req.Nonce, maxRevSeq, now)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}

	respData := domain.HeartbeatResponseData{
		LicID:            lic.ID,
		ActivationID:     act.ID,
		SignedLease:      signedLease,
		RevocationSeq:    maxRevSeq,
		NextHeartbeatSec: s.cfg.HeartbeatIntervalSec,
	}
	env, _ := s.SignEnvelope(ctx, prodCode, req.Nonce, domain.ErrCodeOK, "", respData)
	return env, 200
}

func (s *ClientService) Deactivate(ctx context.Context, ip, traceID string, req domain.DeactivateRequest) (*domain.SignedEnvelope, int) {
	prodCode := strings.ToUpper(strings.TrimSpace(req.ProductCode))
	act, err := s.store.GetActivationByID(ctx, req.ActivationID)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	if act.LicenseID != req.LicID {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, domain.NewAppError(403, domain.ErrCodeActivationNotFound, "activation does not match license"))
	}
	envType := req.Env
	if envType == "" {
		envType = act.Env
	}
	if crypto.MatchFingerprintScore(envType, act.FPFactors, req.FPFactors) < 70 {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, domain.NewAppError(403, domain.ErrCodeFingerprintMismatch, "device fingerprint mismatch on deactivation"))
	}

	lic, err := s.store.ReleaseActivationSeat(ctx, req.LicID, req.ActivationID, domain.ActivationDeactivated, "ONLINE_DEACTIVATED", true)
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "CLIENT_SDK",
		ActorID:      req.ActivationID,
		Action:       "LICENSE_DEACTIVATED",
		ResourceType: "LICENSE",
		ResourceID:   req.LicID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"current_activations": lic.CurrentActivations, "rehost_count": lic.RehostCount},
	})
	env, _ := s.SignEnvelope(ctx, prodCode, req.Nonce, domain.ErrCodeOK, "deactivated", map[string]any{
		"lic_id":              lic.ID,
		"current_activations": lic.CurrentActivations,
		"rehost_count":        lic.RehostCount,
	})
	return env, 200
}

func (s *ClientService) Validate(ctx context.Context, req domain.ValidateRequest) (*domain.SignedEnvelope, int) {
	prodCode := strings.ToUpper(strings.TrimSpace(req.ProductCode))
	lic, err := s.store.GetLicenseByKeyHash(ctx, HashLicenseKey(req.LicenseKey))
	if err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	if err := validateLicenseState(lic); err != nil {
		return s.SignErrorEnvelope(ctx, prodCode, req.Nonce, err)
	}
	env, _ := s.SignEnvelope(ctx, prodCode, req.Nonce, domain.ErrCodeOK, "valid", map[string]any{
		"lic_id":              lic.ID,
		"status":              lic.Status,
		"mode":                lic.Mode,
		"edition":             lic.Edition,
		"expires_at":          lic.ExpiresAt,
		"max_activations":     lic.MaxActivations,
		"current_activations": lic.CurrentActivations,
		"features":            lic.Features,
		"quotas":              lic.Quotas,
	})
	return env, 200
}

func (s *ClientService) buildAndSignLease(lic *domain.License, prod *domain.Product, cust *domain.Customer, key *domain.ProductKey, act domain.LicenseActivation, nonce string, revSeq int64, now time.Time) (string, error) {
	var expPtr *int64
	if lic.ExpiresAt != nil {
		v := lic.ExpiresAt.Unix()
		expPtr = &v
	}
	leaseExp := now.Add(s.cfg.DefaultLeaseDuration).Unix()
	if expPtr != nil && *expPtr < leaseExp {
		leaseExp = *expPtr
	}
	var maintPtr *int64
	if lic.MaintenanceUntil != nil {
		v := lic.MaintenanceUntil.Unix()
		maintPtr = &v
	}
	threshold := lic.BindingConfig.FPThreshold
	if threshold <= 0 {
		threshold = 70
	}
	payload := domain.LicensePayload{
		SchemaVersion:    "1.0",
		LicID:            lic.ID,
		Revision:         lic.Revision,
		KID:              key.KID,
		Alg:              key.Algorithm,
		Iss:              s.cfg.Issuer,
		Iat:              now.Unix(),
		Nbf:              lic.NotBeforeAt.Unix(),
		Exp:              expPtr,
		LeaseExp:         &leaseExp,
		MaintenanceUntil: maintPtr,
		GracePeriodSec:   lic.GracePeriodSec,
		Mode:             lic.Mode,
		Customer:         domain.PayloadCustomer{ID: cust.ID, Name: cust.Name},
		Product:          domain.PayloadProduct{Code: prod.Code, Edition: lic.Edition},
		Binding: domain.PayloadBinding{
			Type:           "NODE_LOCKED",
			MaxActivations: lic.MaxActivations,
			ActivationID:   act.ID,
			FPAlgorithm:    "V2_WEIGHTED",
			FPThreshold:    threshold,
			FPFactors:      act.FPFactors,
			Env:            act.Env,
		},
		Features:      nonNilBoolMap(lic.Features),
		Quotas:        nonNilIntMap(lic.Quotas),
		RevocationSeq: revSeq,
		Nonce:         nonce,
	}
	token, _, _, err := crypto.SignLicensePayload(s.crypto, key.KMSKeyRef, payload)
	return token, err
}

func validateLicenseState(lic *domain.License) error {
	now := time.Now().UTC()
	switch lic.Status {
	case domain.LicStatusRevoked:
		return domain.NewAppError(403, domain.ErrCodeLicRevoked, "license has been revoked")
	case domain.LicStatusSuspended:
		return domain.NewAppError(403, domain.ErrCodeLicSuspended, "license is suspended")
	case domain.LicStatusDraft, domain.LicStatusPending:
		return domain.NewAppError(403, domain.ErrCodeLicNotYetValid, "license is not yet issued")
	case domain.LicStatusExpired:
		return domain.NewAppError(403, domain.ErrCodeLicExpired, "license has expired")
	}
	if now.Before(lic.NotBeforeAt) {
		return domain.NewAppError(403, domain.ErrCodeLicNotYetValid, "license not yet valid")
	}
	if lic.ExpiresAt != nil && now.After(*lic.ExpiresAt) {
		return domain.NewAppError(403, domain.ErrCodeLicExpired, "license has expired")
	}
	return nil
}
