package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/licenguard/server/internal/crypto"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/store"
)

type ProductService struct {
	store  store.Store
	crypto crypto.CryptoProvider
}

func NewProductService(s store.Store, cp crypto.CryptoProvider) *ProductService {
	return &ProductService{store: s, crypto: cp}
}

type CreateProductInput struct {
	Code        string `json:"code" binding:"required"`
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
}

func (s *ProductService) CreateProduct(ctx context.Context, actorID, ip, traceID string, in CreateProductInput) (*domain.Product, *domain.ProductKey, error) {
	code := strings.ToUpper(strings.TrimSpace(in.Code))
	if code == "" {
		return nil, nil, domain.ErrBadRequest("product code is required")
	}
	kp, err := s.crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	prodID := uuid.NewString()
	prod := domain.Product{
		ID:          prodID,
		Code:        code,
		Name:        strings.TrimSpace(in.Name),
		Description: in.Description,
		DefaultAlg:  s.crypto.Algorithm(),
		Status:      "ACTIVE",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	kid := fmt.Sprintf("key_%s_%s", strings.ToLower(strings.ReplaceAll(code, "-", "_")), uuid.NewString()[:8])
	pkey := domain.ProductKey{
		ID:              uuid.NewString(),
		ProductID:       prodID,
		KID:             kid,
		Algorithm:       kp.Algorithm,
		PublicKeyPEM:    kp.PublicKeyPEM,
		PublicKeyRawB64: kp.PublicKeyRawB64,
		KMSKeyRef:       kp.EncryptedPriv,
		Status:          domain.KeyStatusActive,
		ActivatedAt:     now,
		CreatedAt:       now,
	}
	if err := s.store.CreateProduct(ctx, prod, pkey); err != nil {
		return nil, nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "PRODUCT_CREATED",
		ResourceType: "PRODUCT",
		ResourceID:   prod.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"code": prod.Code, "kid": pkey.KID},
	})
	return &prod, &pkey, nil
}

func (s *ProductService) ListProducts(ctx context.Context) ([]domain.Product, error) {
	return s.store.ListProducts(ctx)
}

func (s *ProductService) ListProductKeys(ctx context.Context, productID string) ([]domain.ProductKey, error) {
	return s.store.ListProductKeys(ctx, productID)
}

func (s *ProductService) RotateProductKey(ctx context.Context, actorID, ip, traceID, productID string) (*domain.ProductKey, error) {
	prod, err := s.store.GetProductByID(ctx, productID)
	if err != nil {
		return nil, err
	}
	kp, err := s.crypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	newKey := domain.ProductKey{
		ID:              uuid.NewString(),
		ProductID:       prod.ID,
		KID:             fmt.Sprintf("key_%s_%s", strings.ToLower(strings.ReplaceAll(prod.Code, "-", "_")), uuid.NewString()[:8]),
		Algorithm:       kp.Algorithm,
		PublicKeyPEM:    kp.PublicKeyPEM,
		PublicKeyRawB64: kp.PublicKeyRawB64,
		KMSKeyRef:       kp.EncryptedPriv,
		Status:          domain.KeyStatusActive,
		ActivatedAt:     now,
		CreatedAt:       now,
	}
	if err := s.store.RotateProductKey(ctx, prod.ID, newKey); err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, domain.AuditLog{
		ActorType:    "ADMIN_USER",
		ActorID:      actorID,
		Action:       "KEY_ROTATED",
		ResourceType: "PRODUCT",
		ResourceID:   prod.ID,
		ClientIP:     ip,
		TraceID:      traceID,
		AfterState:   map[string]any{"new_kid": newKey.KID},
	})
	return &newKey, nil
}

type UpsertFeatureInput struct {
	FeatureKey   string `json:"feature_key" binding:"required"`
	DisplayName  string `json:"display_name" binding:"required"`
	ValueType    string `json:"value_type" binding:"required"` // BOOLEAN / INTEGER
	DefaultValue any    `json:"default_value"`
	Description  string `json:"description"`
}

func (s *ProductService) UpsertFeature(ctx context.Context, productID string, in UpsertFeatureInput) (*domain.ProductFeature, error) {
	if _, err := s.store.GetProductByID(ctx, productID); err != nil {
		return nil, err
	}
	vt := strings.ToUpper(strings.TrimSpace(in.ValueType))
	if vt != "BOOLEAN" && vt != "INTEGER" {
		return nil, domain.ErrBadRequest("value_type must be BOOLEAN or INTEGER")
	}
	f := domain.ProductFeature{
		ID:           uuid.NewString(),
		ProductID:    productID,
		FeatureKey:   strings.TrimSpace(in.FeatureKey),
		DisplayName:  strings.TrimSpace(in.DisplayName),
		ValueType:    vt,
		DefaultValue: in.DefaultValue,
		Description:  in.Description,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.UpsertProductFeature(ctx, f); err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *ProductService) ListFeatures(ctx context.Context, productID string) ([]domain.ProductFeature, error) {
	return s.store.ListProductFeatures(ctx, productID)
}
