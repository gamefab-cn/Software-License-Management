package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/licenguard/server/internal/domain"
)

type memorySnapshot struct {
	Roles           map[string]domain.SysRole            `json:"roles"`
	Users           map[string]domain.SysUser            `json:"users"`
	Products        map[string]domain.Product            `json:"products"`
	ProductKeys     map[string]domain.ProductKey         `json:"product_keys"`
	ProductFeatures map[string]domain.ProductFeature     `json:"product_features"`
	Policies        map[string]domain.LicensePolicy      `json:"policies"`
	Customers       map[string]domain.Customer           `json:"customers"`
	Licenses        map[string]domain.License            `json:"licenses"`
	Activations     map[string]domain.LicenseActivation  `json:"activations"`
	Artifacts       map[string]domain.LicenseArtifact    `json:"artifacts"`
	Revocations     map[string]domain.RevocationEntry    `json:"revocations"`
	MaxRevSeq       int64                                `json:"max_rev_seq"`
	AuditLogs       []domain.AuditLog                    `json:"audit_logs"`
	NextAuditID     int64                                `json:"next_audit_id"`
}

type MemoryStore struct {
	mu       sync.RWMutex
	dataFile string
	snap     memorySnapshot
}

func NewMemoryStore(dataFile string) (*MemoryStore, error) {
	s := &MemoryStore{
		dataFile: dataFile,
		snap: memorySnapshot{
			Roles:           make(map[string]domain.SysRole),
			Users:           make(map[string]domain.SysUser),
			Products:        make(map[string]domain.Product),
			ProductKeys:     make(map[string]domain.ProductKey),
			ProductFeatures: make(map[string]domain.ProductFeature),
			Policies:        make(map[string]domain.LicensePolicy),
			Customers:       make(map[string]domain.Customer),
			Licenses:        make(map[string]domain.License),
			Activations:     make(map[string]domain.LicenseActivation),
			Artifacts:       make(map[string]domain.LicenseArtifact),
			Revocations:     make(map[string]domain.RevocationEntry),
			NextAuditID:     1,
		},
	}
	if dataFile != "" {
		if b, err := os.ReadFile(dataFile); err == nil && len(b) > 0 {
			if err := json.Unmarshal(b, &s.snap); err != nil {
				return nil, fmt.Errorf("load memory snapshot: %w", err)
			}
		}
	}
	return s, nil
}

func (s *MemoryStore) persistLocked() error {
	if s.dataFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.dataFile), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.dataFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.dataFile)
}

func (s *MemoryStore) EnsureDefaultAdmin(_ context.Context, username, email, passwordHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var adminRoleID string
	for _, r := range s.snap.Roles {
		if r.Code == "SUPER_ADMIN" {
			adminRoleID = r.ID
			break
		}
	}
	if adminRoleID == "" {
		adminRoleID = uuid.NewString()
		s.snap.Roles[adminRoleID] = domain.SysRole{
			ID:          adminRoleID,
			Code:        "SUPER_ADMIN",
			Name:        "超级管理员",
			Permissions: []string{"*"},
		}
	}
	for _, u := range s.snap.Users {
		if u.Username == username {
			return nil
		}
	}
	uid := uuid.NewString()
	s.snap.Users[uid] = domain.SysUser{
		ID:           uid,
		Username:     username,
		Email:        email,
		PasswordHash: passwordHash,
		RoleID:       adminRoleID,
		RoleCode:     "SUPER_ADMIN",
		Status:       "ACTIVE",
		CreatedAt:    time.Now().UTC(),
	}
	return s.persistLocked()
}

func (s *MemoryStore) GetUserByUsername(_ context.Context, username string) (*domain.SysUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.snap.Users {
		if u.Username == username {
			copyU := u
			return &copyU, nil
		}
	}
	return nil, domain.ErrNotFound("user not found")
}

func (s *MemoryStore) UpdateUserLoginTime(_ context.Context, userID string, t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.snap.Users[userID]
	if !ok {
		return domain.ErrNotFound("user not found")
	}
	u.LastLoginAt = &t
	s.snap.Users[userID] = u
	return s.persistLocked()
}

func (s *MemoryStore) CreateProduct(_ context.Context, p domain.Product, initialKey domain.ProductKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.snap.Products {
		if existing.Code == p.Code {
			return domain.ErrBadRequest("product code already exists")
		}
	}
	s.snap.Products[p.ID] = p
	s.snap.ProductKeys[initialKey.ID] = initialKey
	return s.persistLocked()
}

func (s *MemoryStore) ListProducts(_ context.Context) ([]domain.Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.Product, 0, len(s.snap.Products))
	for _, p := range s.snap.Products {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) GetProductByID(_ context.Context, id string) (*domain.Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.snap.Products[id]
	if !ok {
		return nil, domain.ErrNotFound("product not found")
	}
	return &p, nil
}

func (s *MemoryStore) GetProductByCode(_ context.Context, code string) (*domain.Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.snap.Products {
		if p.Code == code {
			cp := p
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound("product not found")
}

func (s *MemoryStore) ListProductKeys(_ context.Context, productID string) ([]domain.ProductKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.ProductKey
	for _, k := range s.snap.ProductKeys {
		if k.ProductID == productID {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) GetActiveProductKey(_ context.Context, productID string) (*domain.ProductKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.snap.ProductKeys {
		if k.ProductID == productID && k.Status == domain.KeyStatusActive {
			cp := k
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound("active product key not found")
}

func (s *MemoryStore) RotateProductKey(_ context.Context, productID string, newKey domain.ProductKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.snap.Products[productID]; !ok {
		return domain.ErrNotFound("product not found")
	}
	now := time.Now().UTC()
	for id, k := range s.snap.ProductKeys {
		if k.ProductID == productID && k.Status == domain.KeyStatusActive {
			k.Status = domain.KeyStatusVerifyOnly
			k.RotatedAt = &now
			s.snap.ProductKeys[id] = k
		}
	}
	s.snap.ProductKeys[newKey.ID] = newKey
	return s.persistLocked()
}

func (s *MemoryStore) UpsertProductFeature(_ context.Context, f domain.ProductFeature) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, existing := range s.snap.ProductFeatures {
		if existing.ProductID == f.ProductID && existing.FeatureKey == f.FeatureKey {
			f.ID = id
			f.CreatedAt = existing.CreatedAt
			s.snap.ProductFeatures[id] = f
			return s.persistLocked()
		}
	}
	s.snap.ProductFeatures[f.ID] = f
	return s.persistLocked()
}

func (s *MemoryStore) ListProductFeatures(_ context.Context, productID string) ([]domain.ProductFeature, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.ProductFeature
	for _, f := range s.snap.ProductFeatures {
		if f.ProductID == productID {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FeatureKey < out[j].FeatureKey })
	return out, nil
}

func (s *MemoryStore) CreatePolicy(_ context.Context, pol domain.LicensePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.snap.Policies {
		if p.ProductID == pol.ProductID && p.Code == pol.Code {
			return domain.ErrBadRequest("policy code already exists for product")
		}
	}
	s.snap.Policies[pol.ID] = pol
	return s.persistLocked()
}

func (s *MemoryStore) ListPolicies(_ context.Context, productID string) ([]domain.LicensePolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.LicensePolicy
	for _, p := range s.snap.Policies {
		if productID == "" || p.ProductID == productID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) GetPolicyByID(_ context.Context, id string) (*domain.LicensePolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.snap.Policies[id]
	if !ok {
		return nil, domain.ErrNotFound("policy not found")
	}
	return &p, nil
}

func (s *MemoryStore) CreateCustomer(_ context.Context, c domain.Customer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.snap.Customers {
		if existing.Code == c.Code {
			return domain.ErrBadRequest("customer code already exists")
		}
	}
	s.snap.Customers[c.ID] = c
	return s.persistLocked()
}

func (s *MemoryStore) ListCustomers(_ context.Context) ([]domain.Customer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.Customer, 0, len(s.snap.Customers))
	for _, c := range s.snap.Customers {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) GetCustomerByID(_ context.Context, id string) (*domain.Customer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.snap.Customers[id]
	if !ok {
		return nil, domain.ErrNotFound("customer not found")
	}
	return &c, nil
}

func (s *MemoryStore) CreateLicense(_ context.Context, lic domain.License) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.Licenses[lic.ID] = lic
	return s.persistLocked()
}

func (s *MemoryStore) enrichLicenseLocked(lic domain.License) domain.License {
	if p, ok := s.snap.Products[lic.ProductID]; ok {
		lic.ProductCode = p.Code
	}
	if c, ok := s.snap.Customers[lic.CustomerID]; ok {
		lic.CustomerName = c.Name
	}
	return lic
}

func (s *MemoryStore) ListLicenses(_ context.Context, statusFilter, productIDFilter string) ([]domain.License, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.License
	for _, l := range s.snap.Licenses {
		if statusFilter != "" && l.Status != statusFilter {
			continue
		}
		if productIDFilter != "" && l.ProductID != productIDFilter {
			continue
		}
		out = append(out, s.enrichLicenseLocked(l))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) GetLicenseByID(_ context.Context, id string) (*domain.License, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l, ok := s.snap.Licenses[id]
	if !ok {
		return nil, domain.NewAppError(404, domain.ErrCodeLicNotFound, "license not found")
	}
	enriched := s.enrichLicenseLocked(l)
	return &enriched, nil
}

func (s *MemoryStore) GetLicenseByKeyHash(_ context.Context, keyHash string) (*domain.License, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, l := range s.snap.Licenses {
		if l.LicenseKeyHash == keyHash {
			enriched := s.enrichLicenseLocked(l)
			return &enriched, nil
		}
	}
	return nil, domain.NewAppError(404, domain.ErrCodeLicNotFound, "license key not found")
}

func (s *MemoryStore) UpdateLicense(_ context.Context, lic domain.License) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.snap.Licenses[lic.ID]; !ok {
		return domain.ErrNotFound("license not found")
	}
	s.snap.Licenses[lic.ID] = lic
	return s.persistLocked()
}

func (s *MemoryStore) UpsertActivationAndIncrementSeat(_ context.Context, licID string, expectedVersion int, act domain.LicenseActivation, isNewSeat bool) (*domain.License, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lic, ok := s.snap.Licenses[licID]
	if !ok {
		return nil, domain.NewAppError(404, domain.ErrCodeLicNotFound, "license not found")
	}
	if lic.Version != expectedVersion {
		return nil, domain.NewAppError(409, domain.ErrCodeBadRequest, "concurrent modification detected")
	}
	if isNewSeat {
		if lic.CurrentActivations >= lic.MaxActivations {
			return nil, domain.NewAppError(409, domain.ErrCodeSeatLimitExceeded, "activation seat limit exceeded")
		}
		lic.CurrentActivations++
	}
	if lic.Status == domain.LicStatusIssued {
		lic.Status = domain.LicStatusActive
	}
	lic.Version++
	lic.UpdatedAt = time.Now().UTC()
	s.snap.Licenses[licID] = lic
	s.snap.Activations[act.ID] = act
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	enriched := s.enrichLicenseLocked(lic)
	return &enriched, nil
}

func (s *MemoryStore) ReleaseActivationSeat(_ context.Context, licID string, actID string, newStatus string, receipt string, incrementRehost bool) (*domain.License, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lic, ok := s.snap.Licenses[licID]
	if !ok {
		return nil, domain.NewAppError(404, domain.ErrCodeLicNotFound, "license not found")
	}
	act, ok := s.snap.Activations[actID]
	if !ok || act.LicenseID != licID {
		return nil, domain.NewAppError(404, domain.ErrCodeActivationNotFound, "activation not found")
	}
	if incrementRehost && lic.RehostCount >= lic.RehostLimit {
		return nil, domain.NewAppError(409, domain.ErrCodeRehostLimitExceeded, "rehost limit exceeded; approval required")
	}
	if act.Status == domain.ActivationActive {
		now := time.Now().UTC()
		act.Status = newStatus
		act.DeactivatedAt = &now
		act.DeactivationReceipt = receipt
		s.snap.Activations[actID] = act
		if lic.CurrentActivations > 0 {
			lic.CurrentActivations--
		}
		if incrementRehost {
			lic.RehostCount++
		}
		lic.Version++
		lic.UpdatedAt = now
		s.snap.Licenses[licID] = lic
	}
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	enriched := s.enrichLicenseLocked(lic)
	return &enriched, nil
}

func (s *MemoryStore) ListActivationsByLicense(_ context.Context, licID string) ([]domain.LicenseActivation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.LicenseActivation
	for _, a := range s.snap.Activations {
		if a.LicenseID == licID {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ActivatedAt.After(out[j].ActivatedAt) })
	return out, nil
}

func (s *MemoryStore) GetActivationByID(_ context.Context, actID string) (*domain.LicenseActivation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.snap.Activations[actID]
	if !ok {
		return nil, domain.NewAppError(404, domain.ErrCodeActivationNotFound, "activation not found")
	}
	return &a, nil
}

func (s *MemoryStore) BatchUpdateHeartbeat(_ context.Context, items []HeartbeatBufferItem) error {
	if len(items) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range items {
		act, ok := s.snap.Activations[item.ActivationID]
		if !ok {
			continue
		}
		act.LastHeartbeatAt = item.Timestamp
		if item.IP != "" {
			act.LastIP = item.IP
		}
		if item.AppVersion != "" {
			act.AppVersion = item.AppVersion
		}
		if item.SDKVersion != "" {
			act.SDKVersion = item.SDKVersion
		}
		s.snap.Activations[item.ActivationID] = act
	}
	return s.persistLocked()
}

func (s *MemoryStore) SaveArtifact(_ context.Context, art domain.LicenseArtifact) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.Artifacts[art.ID] = art
	return s.persistLocked()
}

func (s *MemoryStore) ListArtifactsByLicense(_ context.Context, licID string) ([]domain.LicenseArtifact, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.LicenseArtifact
	for _, a := range s.snap.Artifacts {
		if a.LicenseID == licID {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Revision > out[j].Revision })
	return out, nil
}

func (s *MemoryStore) AddRevocation(_ context.Context, entry domain.RevocationEntry) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.snap.Revocations[entry.LicenseID]; ok {
		return existing.RevocationSeq, nil
	}
	s.snap.MaxRevSeq++
	entry.RevocationSeq = s.snap.MaxRevSeq
	s.snap.Revocations[entry.LicenseID] = entry
	if err := s.persistLocked(); err != nil {
		return 0, err
	}
	return entry.RevocationSeq, nil
}

func (s *MemoryStore) GetMaxRevocationSeq(_ context.Context) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap.MaxRevSeq, nil
}

func (s *MemoryStore) IsLicenseRevoked(_ context.Context, licID string) (bool, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.snap.Revocations[licID]
	if !ok {
		return false, s.snap.MaxRevSeq, nil
	}
	return true, entry.RevocationSeq, nil
}

func (s *MemoryStore) AppendAuditLog(_ context.Context, log domain.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	log.ID = s.snap.NextAuditID
	s.snap.NextAuditID++
	if log.EventTime.IsZero() {
		log.EventTime = time.Now().UTC()
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s|%s", log.ID, log.EventTime.Format(time.RFC3339Nano), log.ActorID, log.Action, log.ResourceID)))
	log.EntryHash = hex.EncodeToString(sum[:])
	s.snap.AuditLogs = append(s.snap.AuditLogs, log)
	if len(s.snap.AuditLogs) > 5000 {
		s.snap.AuditLogs = s.snap.AuditLogs[len(s.snap.AuditLogs)-5000:]
	}
	return s.persistLocked()
}

func (s *MemoryStore) ListAuditLogs(_ context.Context, resourceID string, limit int) ([]domain.AuditLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []domain.AuditLog
	for i := len(s.snap.AuditLogs) - 1; i >= 0; i-- {
		item := s.snap.AuditLogs[i]
		if resourceID != "" && item.ResourceID != resourceID {
			continue
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *MemoryStore) GetDashboardMetrics(_ context.Context) (*domain.DashboardMetrics, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	soon := now.Add(30 * 24 * time.Hour)

	m := &domain.DashboardMetrics{
		TotalProducts:   len(s.snap.Products),
		TotalCustomers:  len(s.snap.Customers),
		TotalLicenses:   len(s.snap.Licenses),
		StatusBreakdown: make(map[string]int),
	}
	for _, l := range s.snap.Licenses {
		m.StatusBreakdown[l.Status]++
		if l.Status == domain.LicStatusActive || l.Status == domain.LicStatusIssued {
			m.ActiveLicenses++
			if l.ExpiresAt != nil && l.ExpiresAt.After(now) && l.ExpiresAt.Before(soon) {
				m.ExpiringSoonCount++
				m.ExpiringSoonList = append(m.ExpiringSoonList, s.enrichLicenseLocked(l))
			}
		}
		if l.Status == domain.LicStatusRevoked {
			m.RevokedLicenses++
		}
	}
	for _, a := range s.snap.Activations {
		if a.Status == domain.ActivationActive {
			m.ActiveDevices++
		}
	}
	sort.Slice(m.ExpiringSoonList, func(i, j int) bool {
		return m.ExpiringSoonList[i].ExpiresAt.Before(*m.ExpiringSoonList[j].ExpiresAt)
	})
	if len(m.ExpiringSoonList) > 10 {
		m.ExpiringSoonList = m.ExpiringSoonList[:10]
	}
	start := len(s.snap.AuditLogs) - 10
	if start < 0 {
		start = 0
	}
	for i := len(s.snap.AuditLogs) - 1; i >= start; i-- {
		m.RecentAuditLogs = append(m.RecentAuditLogs, s.snap.AuditLogs[i])
	}
	return m, nil
}

// --- In-memory CacheLocker implementation ---

type MemoryCacheLocker struct {
	locksMu    sync.Mutex
	keyLocks   map[string]*sync.Mutex
	rlMu       sync.Mutex
	rateWindow map[string][]time.Time
	hbMu       sync.Mutex
	hbBuffer   map[string]HeartbeatBufferItem
	revMu      sync.RWMutex
	revoked    map[string]int64
}

func NewMemoryCacheLocker() *MemoryCacheLocker {
	return &MemoryCacheLocker{
		keyLocks:   make(map[string]*sync.Mutex),
		rateWindow: make(map[string][]time.Time),
		hbBuffer:   make(map[string]HeartbeatBufferItem),
		revoked:    make(map[string]int64),
	}
}

func (c *MemoryCacheLocker) AcquireLock(_ context.Context, key string, _ time.Duration) (func(), bool, error) {
	c.locksMu.Lock()
	mu, ok := c.keyLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		c.keyLocks[key] = mu
	}
	c.locksMu.Unlock()

	mu.Lock()
	return func() { mu.Unlock() }, true, nil
}

func (c *MemoryCacheLocker) AllowRate(_ context.Context, key string, limit int, window time.Duration) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	c.rlMu.Lock()
	defer c.rlMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-window)
	history := c.rateWindow[key]
	kept := history[:0]
	for _, ts := range history {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		c.rateWindow[key] = kept
		return false, nil
	}
	kept = append(kept, now)
	c.rateWindow[key] = kept
	return true, nil
}

func (c *MemoryCacheLocker) PushHeartbeat(_ context.Context, item HeartbeatBufferItem) error {
	c.hbMu.Lock()
	defer c.hbMu.Unlock()
	c.hbBuffer[item.ActivationID] = item
	return nil
}

func (c *MemoryCacheLocker) PopAllHeartbeats(_ context.Context) ([]HeartbeatBufferItem, error) {
	c.hbMu.Lock()
	defer c.hbMu.Unlock()
	if len(c.hbBuffer) == 0 {
		return nil, nil
	}
	out := make([]HeartbeatBufferItem, 0, len(c.hbBuffer))
	for _, item := range c.hbBuffer {
		out = append(out, item)
	}
	c.hbBuffer = make(map[string]HeartbeatBufferItem)
	return out, nil
}

func (c *MemoryCacheLocker) MarkRevoked(_ context.Context, licenseID string, seq int64) error {
	c.revMu.Lock()
	defer c.revMu.Unlock()
	c.revoked[licenseID] = seq
	return nil
}

func (c *MemoryCacheLocker) IsRevokedCached(_ context.Context, licenseID string) (bool, int64, bool) {
	c.revMu.RLock()
	defer c.revMu.RUnlock()
	seq, ok := c.revoked[licenseID]
	return ok, seq, ok
}
