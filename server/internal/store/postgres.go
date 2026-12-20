package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/licenguard/server/internal/domain"
)

type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) EnsureDefaultAdmin(ctx context.Context, username, email, passwordHash string) error {
	var roleID string
	err := s.pool.QueryRow(ctx, `SELECT id::text FROM sys_roles WHERE code = 'SUPER_ADMIN'`).Scan(&roleID)
	if errors.Is(err, pgx.ErrNoRows) {
		roleID = uuid.NewString()
		_, err = s.pool.Exec(ctx,
			`INSERT INTO sys_roles (id, code, name, permissions) VALUES ($1::uuid, 'SUPER_ADMIN', '超级管理员', '["*"]'::jsonb)
			 ON CONFLICT (code) DO NOTHING`, roleID)
		if err != nil {
			return err
		}
		err = s.pool.QueryRow(ctx, `SELECT id::text FROM sys_roles WHERE code = 'SUPER_ADMIN'`).Scan(&roleID)
	}
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO sys_users (id, username, email, password_hash, role_id, status)
		 VALUES ($1::uuid, $2, $3, $4, $5::uuid, 'ACTIVE')
		 ON CONFLICT (username) DO NOTHING`,
		uuid.NewString(), username, email, passwordHash, roleID)
	return err
}

func (s *PostgresStore) GetUserByUsername(ctx context.Context, username string) (*domain.SysUser, error) {
	var u domain.SysUser
	err := s.pool.QueryRow(ctx,
		`SELECT u.id::text, u.username, u.email, u.password_hash, u.role_id::text, r.code, u.status, u.last_login_at, u.created_at
		 FROM sys_users u JOIN sys_roles r ON u.role_id = r.id WHERE u.username = $1`, username).
		Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.RoleID, &u.RoleCode, &u.Status, &u.LastLoginAt, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound("user not found")
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) UpdateUserLoginTime(ctx context.Context, userID string, t time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE sys_users SET last_login_at = $1 WHERE id = $2::uuid`, t, userID)
	return err
}

func (s *PostgresStore) CreateProduct(ctx context.Context, p domain.Product, initialKey domain.ProductKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx,
		`INSERT INTO products (id, code, name, description, default_alg, status, created_at, updated_at)
		 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`,
		p.ID, p.Code, p.Name, p.Description, p.DefaultAlg, p.Status, p.CreatedAt, p.UpdatedAt)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO product_keys (id, product_id, kid, algorithm, public_key_pem, public_key_raw_b64, kms_key_ref, status, activated_at, created_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10)`,
		initialKey.ID, initialKey.ProductID, initialKey.KID, initialKey.Algorithm, initialKey.PublicKeyPEM, initialKey.PublicKeyRawB64, initialKey.KMSKeyRef, initialKey.Status, initialKey.ActivatedAt, initialKey.CreatedAt)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) ListProducts(ctx context.Context) ([]domain.Product, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, code, name, description, default_alg, status, created_at, updated_at FROM products ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Product
	for rows.Next() {
		var p domain.Product
		if err := rows.Scan(&p.ID, &p.Code, &p.Name, &p.Description, &p.DefaultAlg, &p.Status, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetProductByID(ctx context.Context, id string) (*domain.Product, error) {
	var p domain.Product
	err := s.pool.QueryRow(ctx, `SELECT id::text, code, name, description, default_alg, status, created_at, updated_at FROM products WHERE id = $1::uuid`, id).
		Scan(&p.ID, &p.Code, &p.Name, &p.Description, &p.DefaultAlg, &p.Status, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound("product not found")
	}
	return &p, err
}

func (s *PostgresStore) GetProductByCode(ctx context.Context, code string) (*domain.Product, error) {
	var p domain.Product
	err := s.pool.QueryRow(ctx, `SELECT id::text, code, name, description, default_alg, status, created_at, updated_at FROM products WHERE code = $1`, code).
		Scan(&p.ID, &p.Code, &p.Name, &p.Description, &p.DefaultAlg, &p.Status, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound("product not found")
	}
	return &p, err
}

func (s *PostgresStore) ListProductKeys(ctx context.Context, productID string) ([]domain.ProductKey, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, product_id::text, kid, algorithm, public_key_pem, public_key_raw_b64, kms_key_ref, status, activated_at, rotated_at, revoked_at, created_at
		 FROM product_keys WHERE product_id = $1::uuid ORDER BY created_at DESC`, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProductKey
	for rows.Next() {
		var k domain.ProductKey
		if err := rows.Scan(&k.ID, &k.ProductID, &k.KID, &k.Algorithm, &k.PublicKeyPEM, &k.PublicKeyRawB64, &k.KMSKeyRef, &k.Status, &k.ActivatedAt, &k.RotatedAt, &k.RevokedAt, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetActiveProductKey(ctx context.Context, productID string) (*domain.ProductKey, error) {
	var k domain.ProductKey
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, product_id::text, kid, algorithm, public_key_pem, public_key_raw_b64, kms_key_ref, status, activated_at, rotated_at, revoked_at, created_at
		 FROM product_keys WHERE product_id = $1::uuid AND status = 'ACTIVE' LIMIT 1`, productID).
		Scan(&k.ID, &k.ProductID, &k.KID, &k.Algorithm, &k.PublicKeyPEM, &k.PublicKeyRawB64, &k.KMSKeyRef, &k.Status, &k.ActivatedAt, &k.RotatedAt, &k.RevokedAt, &k.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound("active product key not found")
	}
	return &k, err
}

func (s *PostgresStore) RotateProductKey(ctx context.Context, productID string, newKey domain.ProductKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `UPDATE product_keys SET status = 'VERIFY_ONLY', rotated_at = $1 WHERE product_id = $2::uuid AND status = 'ACTIVE'`, now, productID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO product_keys (id, product_id, kid, algorithm, public_key_pem, public_key_raw_b64, kms_key_ref, status, activated_at, created_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10)`,
		newKey.ID, newKey.ProductID, newKey.KID, newKey.Algorithm, newKey.PublicKeyPEM, newKey.PublicKeyRawB64, newKey.KMSKeyRef, newKey.Status, newKey.ActivatedAt, newKey.CreatedAt)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) UpsertProductFeature(ctx context.Context, f domain.ProductFeature) error {
	valBytes, _ := json.Marshal(f.DefaultValue)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO product_features (id, product_id, feature_key, display_name, value_type, default_value, description, created_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7, $8)
		 ON CONFLICT (product_id, feature_key) DO UPDATE SET display_name = EXCLUDED.display_name, value_type = EXCLUDED.value_type, default_value = EXCLUDED.default_value, description = EXCLUDED.description`,
		f.ID, f.ProductID, f.FeatureKey, f.DisplayName, f.ValueType, string(valBytes), f.Description, f.CreatedAt)
	return err
}

func (s *PostgresStore) ListProductFeatures(ctx context.Context, productID string) ([]domain.ProductFeature, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, product_id::text, feature_key, display_name, value_type, default_value, description, created_at
		 FROM product_features WHERE product_id = $1::uuid ORDER BY feature_key`, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProductFeature
	for rows.Next() {
		var f domain.ProductFeature
		var rawVal []byte
		if err := rows.Scan(&f.ID, &f.ProductID, &f.FeatureKey, &f.DisplayName, &f.ValueType, &rawVal, &f.Description, &f.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawVal, &f.DefaultValue)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreatePolicy(ctx context.Context, pol domain.LicensePolicy) error {
	featB, _ := json.Marshal(pol.FeaturesTemplate)
	quotaB, _ := json.Marshal(pol.QuotasTemplate)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO license_policies (id, product_id, code, name, edition, default_mode, duration_days, maintenance_days, grace_period_sec, max_activations, rehost_limit, fp_threshold, features_template, quotas_template, created_at, updated_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14::jsonb, $15, $16)`,
		pol.ID, pol.ProductID, pol.Code, pol.Name, pol.Edition, pol.DefaultMode, pol.DurationDays, pol.MaintenanceDays, pol.GracePeriodSec, pol.MaxActivations, pol.RehostLimit, pol.FPThreshold, string(featB), string(quotaB), pol.CreatedAt, pol.UpdatedAt)
	return err
}

func (s *PostgresStore) ListPolicies(ctx context.Context, productID string) ([]domain.LicensePolicy, error) {
	q := `SELECT id::text, product_id::text, code, name, edition, default_mode, duration_days, maintenance_days, grace_period_sec, max_activations, rehost_limit, fp_threshold, features_template, quotas_template, created_at, updated_at FROM license_policies`
	var args []any
	if productID != "" {
		q += ` WHERE product_id = $1::uuid`
		args = append(args, productID)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.LicensePolicy
	for rows.Next() {
		var p domain.LicensePolicy
		var fb, qb []byte
		if err := rows.Scan(&p.ID, &p.ProductID, &p.Code, &p.Name, &p.Edition, &p.DefaultMode, &p.DurationDays, &p.MaintenanceDays, &p.GracePeriodSec, &p.MaxActivations, &p.RehostLimit, &p.FPThreshold, &fb, &qb, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(fb, &p.FeaturesTemplate)
		_ = json.Unmarshal(qb, &p.QuotasTemplate)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetPolicyByID(ctx context.Context, id string) (*domain.LicensePolicy, error) {
	var p domain.LicensePolicy
	var fb, qb []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, product_id::text, code, name, edition, default_mode, duration_days, maintenance_days, grace_period_sec, max_activations, rehost_limit, fp_threshold, features_template, quotas_template, created_at, updated_at FROM license_policies WHERE id = $1::uuid`, id).
		Scan(&p.ID, &p.ProductID, &p.Code, &p.Name, &p.Edition, &p.DefaultMode, &p.DurationDays, &p.MaintenanceDays, &p.GracePeriodSec, &p.MaxActivations, &p.RehostLimit, &p.FPThreshold, &fb, &qb, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound("policy not found")
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(fb, &p.FeaturesTemplate)
	_ = json.Unmarshal(qb, &p.QuotasTemplate)
	return &p, nil
}

func (s *PostgresStore) CreateCustomer(ctx context.Context, c domain.Customer) error {
	tagsB, _ := json.Marshal(c.Tags)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO customers (id, code, name, contact_name, contact_email, contact_phone, tags, status, created_at, updated_at)
		 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10)`,
		c.ID, c.Code, c.Name, c.ContactName, c.ContactEmail, c.ContactPhone, string(tagsB), c.Status, c.CreatedAt, c.UpdatedAt)
	return err
}

func (s *PostgresStore) ListCustomers(ctx context.Context) ([]domain.Customer, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, code, name, contact_name, contact_email, contact_phone, tags, status, created_at, updated_at FROM customers ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Customer
	for rows.Next() {
		var c domain.Customer
		var tb []byte
		if err := rows.Scan(&c.ID, &c.Code, &c.Name, &c.ContactName, &c.ContactEmail, &c.ContactPhone, &tb, &c.Status, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(tb, &c.Tags)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetCustomerByID(ctx context.Context, id string) (*domain.Customer, error) {
	var c domain.Customer
	var tb []byte
	err := s.pool.QueryRow(ctx, `SELECT id::text, code, name, contact_name, contact_email, contact_phone, tags, status, created_at, updated_at FROM customers WHERE id = $1::uuid`, id).
		Scan(&c.ID, &c.Code, &c.Name, &c.ContactName, &c.ContactEmail, &c.ContactPhone, &tb, &c.Status, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound("customer not found")
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(tb, &c.Tags)
	return &c, nil
}

func (s *PostgresStore) CreateLicense(ctx context.Context, lic domain.License) error {
	fb, _ := json.Marshal(lic.Features)
	qb, _ := json.Marshal(lic.Quotas)
	bb, _ := json.Marshal(lic.BindingConfig)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO licenses (id, lic_no, license_key_hash, license_key_prefix, product_id, customer_id, policy_id, edition, mode, status, issued_at, not_before_at, expires_at, maintenance_until, grace_period_sec, max_activations, current_activations, rehost_limit, rehost_count, features_json, quotas_json, binding_config_json, revision, version, remark, created_by, created_at, updated_at)
		 VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6::uuid, $7::uuid, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20::jsonb, $21::jsonb, $22::jsonb, $23, $24, $25, $26::uuid, $27, $28)`,
		lic.ID, lic.LicNo, lic.LicenseKeyHash, lic.LicenseKeyPrefix, lic.ProductID, lic.CustomerID, lic.PolicyID, lic.Edition, lic.Mode, lic.Status, lic.IssuedAt, lic.NotBeforeAt, lic.ExpiresAt, lic.MaintenanceUntil, lic.GracePeriodSec, lic.MaxActivations, lic.CurrentActivations, lic.RehostLimit, lic.RehostCount, string(fb), string(qb), string(bb), lic.Revision, lic.Version, lic.Remark, lic.CreatedBy, lic.CreatedAt, lic.UpdatedAt)
	return err
}

func scanLicenseRow(row pgx.Row) (*domain.License, error) {
	var l domain.License
	var fb, qb, bb []byte
	err := row.Scan(
		&l.ID, &l.LicNo, &l.LicenseKeyHash, &l.LicenseKeyPrefix,
		&l.ProductID, &l.ProductCode, &l.CustomerID, &l.CustomerName, &l.PolicyID,
		&l.Edition, &l.Mode, &l.Status, &l.IssuedAt, &l.NotBeforeAt, &l.ExpiresAt, &l.MaintenanceUntil,
		&l.GracePeriodSec, &l.MaxActivations, &l.CurrentActivations, &l.RehostLimit, &l.RehostCount,
		&fb, &qb, &bb, &l.Revision, &l.Version, &l.Remark, &l.CreatedBy, &l.CreatedAt, &l.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(fb, &l.Features)
	_ = json.Unmarshal(qb, &l.Quotas)
	_ = json.Unmarshal(bb, &l.BindingConfig)
	return &l, nil
}

const licenseSelectSQL = `SELECT l.id::text, l.lic_no, l.license_key_hash, l.license_key_prefix,
	l.product_id::text, p.code, l.customer_id::text, c.name, l.policy_id::text,
	l.edition, l.mode, l.status, l.issued_at, l.not_before_at, l.expires_at, l.maintenance_until,
	l.grace_period_sec, l.max_activations, l.current_activations, l.rehost_limit, l.rehost_count,
	l.features_json, l.quotas_json, l.binding_config_json, l.revision, l.version, l.remark, l.created_by::text, l.created_at, l.updated_at
	FROM licenses l JOIN products p ON l.product_id = p.id JOIN customers c ON l.customer_id = c.id`

func (s *PostgresStore) ListLicenses(ctx context.Context, statusFilter, productIDFilter string) ([]domain.License, error) {
	q := licenseSelectSQL + ` WHERE 1=1`
	var args []any
	idx := 1
	if statusFilter != "" {
		q += fmt.Sprintf(" AND l.status = $%d", idx)
		args = append(args, statusFilter)
		idx++
	}
	if productIDFilter != "" {
		q += fmt.Sprintf(" AND l.product_id = $%d::uuid", idx)
		args = append(args, productIDFilter)
		idx++
	}
	q += ` ORDER BY l.created_at DESC`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.License
	for rows.Next() {
		l, err := scanLicenseRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetLicenseByID(ctx context.Context, id string) (*domain.License, error) {
	l, err := scanLicenseRow(s.pool.QueryRow(ctx, licenseSelectSQL+` WHERE l.id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NewAppError(404, domain.ErrCodeLicNotFound, "license not found")
	}
	return l, err
}

func (s *PostgresStore) GetLicenseByKeyHash(ctx context.Context, keyHash string) (*domain.License, error) {
	l, err := scanLicenseRow(s.pool.QueryRow(ctx, licenseSelectSQL+` WHERE l.license_key_hash = $1`, keyHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NewAppError(404, domain.ErrCodeLicNotFound, "license key not found")
	}
	return l, err
}

func (s *PostgresStore) UpdateLicense(ctx context.Context, lic domain.License) error {
	fb, _ := json.Marshal(lic.Features)
	qb, _ := json.Marshal(lic.Quotas)
	bb, _ := json.Marshal(lic.BindingConfig)
	tag, err := s.pool.Exec(ctx,
		`UPDATE licenses SET status = $1, expires_at = $2, maintenance_until = $3, grace_period_sec = $4,
		 max_activations = $5, current_activations = $6, rehost_limit = $7, rehost_count = $8,
		 features_json = $9::jsonb, quotas_json = $10::jsonb, binding_config_json = $11::jsonb,
		 revision = $12, version = version + 1, remark = $13, license_key_hash = $14, license_key_prefix = $15, updated_at = NOW()
		 WHERE id = $16::uuid AND version = $17`,
		lic.Status, lic.ExpiresAt, lic.MaintenanceUntil, lic.GracePeriodSec,
		lic.MaxActivations, lic.CurrentActivations, lic.RehostLimit, lic.RehostCount,
		string(fb), string(qb), string(bb), lic.Revision, lic.Remark, lic.LicenseKeyHash, lic.LicenseKeyPrefix, lic.ID, lic.Version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrBadRequest("concurrent update conflict")
	}
	return nil
}

func (s *PostgresStore) UpsertActivationAndIncrementSeat(ctx context.Context, licID string, expectedVersion int, act domain.LicenseActivation, isNewSeat bool) (*domain.License, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if isNewSeat {
		tag, err := tx.Exec(ctx,
			`UPDATE licenses SET current_activations = current_activations + 1,
			 status = CASE WHEN status = 'ISSUED' THEN 'ACTIVE' ELSE status END,
			 version = version + 1, updated_at = NOW()
			 WHERE id = $1::uuid AND version = $2 AND current_activations < max_activations`,
			licID, expectedVersion)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			return nil, domain.NewAppError(409, domain.ErrCodeSeatLimitExceeded, "seat limit exceeded or concurrent conflict")
		}
	} else {
		_, err := tx.Exec(ctx,
			`UPDATE licenses SET status = CASE WHEN status = 'ISSUED' THEN 'ACTIVE' ELSE status END, version = version + 1, updated_at = NOW()
			 WHERE id = $1::uuid AND version = $2`, licID, expectedVersion)
		if err != nil {
			return nil, err
		}
	}

	fpB, _ := json.Marshal(act.FPFactors)
	_, err = tx.Exec(ctx,
		`INSERT INTO license_activations (id, license_id, device_fingerprint_hash, fp_factors_json, env, hostname, os_info, app_version, sdk_version, last_ip, status, activated_at, last_heartbeat_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		 ON CONFLICT (id) DO UPDATE SET fp_factors_json = EXCLUDED.fp_factors_json, hostname = EXCLUDED.hostname, app_version = EXCLUDED.app_version, sdk_version = EXCLUDED.sdk_version, last_ip = EXCLUDED.last_ip, last_heartbeat_at = EXCLUDED.last_heartbeat_at`,
		act.ID, act.LicenseID, act.DeviceFingerprintHash, string(fpB), act.Env, act.Hostname, act.OSInfo, act.AppVersion, act.SDKVersion, act.LastIP, act.Status, act.ActivatedAt, act.LastHeartbeatAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetLicenseByID(ctx, licID)
}

func (s *PostgresStore) ReleaseActivationSeat(ctx context.Context, licID string, actID string, newStatus string, receipt string, incrementRehost bool) (*domain.License, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var currentStatus string
	err = tx.QueryRow(ctx, `SELECT status FROM license_activations WHERE id = $1::uuid AND license_id = $2::uuid FOR UPDATE`, actID, licID).Scan(&currentStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NewAppError(404, domain.ErrCodeActivationNotFound, "activation not found")
	}
	if err != nil {
		return nil, err
	}
	if currentStatus == domain.ActivationActive {
		if incrementRehost {
			tag, err := tx.Exec(ctx,
				`UPDATE licenses SET current_activations = GREATEST(0, current_activations - 1), rehost_count = rehost_count + 1, version = version + 1, updated_at = NOW()
				 WHERE id = $1::uuid AND rehost_count < rehost_limit`, licID)
			if err != nil {
				return nil, err
			}
			if tag.RowsAffected() == 0 {
				return nil, domain.NewAppError(409, domain.ErrCodeRehostLimitExceeded, "rehost limit exceeded")
			}
		} else {
			_, err := tx.Exec(ctx,
				`UPDATE licenses SET current_activations = GREATEST(0, current_activations - 1), version = version + 1, updated_at = NOW() WHERE id = $1::uuid`, licID)
			if err != nil {
				return nil, err
			}
		}
		_, err = tx.Exec(ctx,
			`UPDATE license_activations SET status = $1, deactivated_at = NOW(), deactivation_receipt = $2 WHERE id = $3::uuid`,
			newStatus, receipt, actID)
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetLicenseByID(ctx, licID)
}

func (s *PostgresStore) ListActivationsByLicense(ctx context.Context, licID string) ([]domain.LicenseActivation, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, license_id::text, device_fingerprint_hash, fp_factors_json, env, hostname, os_info, app_version, sdk_version, last_ip, status, activated_at, last_heartbeat_at, deactivated_at, deactivation_receipt
		 FROM license_activations WHERE license_id = $1::uuid ORDER BY activated_at DESC`, licID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.LicenseActivation
	for rows.Next() {
		var a domain.LicenseActivation
		var fpb []byte
		if err := rows.Scan(&a.ID, &a.LicenseID, &a.DeviceFingerprintHash, &fpb, &a.Env, &a.Hostname, &a.OSInfo, &a.AppVersion, &a.SDKVersion, &a.LastIP, &a.Status, &a.ActivatedAt, &a.LastHeartbeatAt, &a.DeactivatedAt, &a.DeactivationReceipt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(fpb, &a.FPFactors)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetActivationByID(ctx context.Context, actID string) (*domain.LicenseActivation, error) {
	var a domain.LicenseActivation
	var fpb []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, license_id::text, device_fingerprint_hash, fp_factors_json, env, hostname, os_info, app_version, sdk_version, last_ip, status, activated_at, last_heartbeat_at, deactivated_at, deactivation_receipt
		 FROM license_activations WHERE id = $1::uuid`, actID).
		Scan(&a.ID, &a.LicenseID, &a.DeviceFingerprintHash, &fpb, &a.Env, &a.Hostname, &a.OSInfo, &a.AppVersion, &a.SDKVersion, &a.LastIP, &a.Status, &a.ActivatedAt, &a.LastHeartbeatAt, &a.DeactivatedAt, &a.DeactivationReceipt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NewAppError(404, domain.ErrCodeActivationNotFound, "activation not found")
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(fpb, &a.FPFactors)
	return &a, nil
}

func (s *PostgresStore) BatchUpdateHeartbeat(ctx context.Context, items []HeartbeatBufferItem) error {
	if len(items) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, it := range items {
		batch.Queue(
			`UPDATE license_activations SET last_heartbeat_at = $1, last_ip = COALESCE(NULLIF($2, ''), last_ip), app_version = COALESCE(NULLIF($3, ''), app_version), sdk_version = COALESCE(NULLIF($4, ''), sdk_version) WHERE id = $5::uuid`,
			it.Timestamp, it.IP, it.AppVersion, it.SDKVersion, it.ActivationID,
		)
	}
	br := s.pool.SendBatch(ctx, batch)
	defer br.Close()
	for range items {
		if _, err := br.Exec(); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) SaveArtifact(ctx context.Context, art domain.LicenseArtifact) error {
	pb, _ := json.Marshal(art.Payload)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO license_artifacts (id, license_id, revision, artifact_type, kid, algorithm, payload_json, signed_token, payload_sha256, issued_by, created_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7::jsonb, $8, $9, $10::uuid, $11)
		 ON CONFLICT (license_id, revision, payload_sha256) DO NOTHING`,
		art.ID, art.LicenseID, art.Revision, art.ArtifactType, art.KID, art.Algorithm, string(pb), art.SignedToken, art.PayloadSHA256, art.IssuedBy, art.CreatedAt)
	return err
}

func (s *PostgresStore) ListArtifactsByLicense(ctx context.Context, licID string) ([]domain.LicenseArtifact, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, license_id::text, revision, artifact_type, kid, algorithm, payload_json, signed_token, payload_sha256, issued_by::text, created_at
		 FROM license_artifacts WHERE license_id = $1::uuid ORDER BY revision DESC`, licID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.LicenseArtifact
	for rows.Next() {
		var a domain.LicenseArtifact
		var pb []byte
		if err := rows.Scan(&a.ID, &a.LicenseID, &a.Revision, &a.ArtifactType, &a.KID, &a.Algorithm, &pb, &a.SignedToken, &a.PayloadSHA256, &a.IssuedBy, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(pb, &a.Payload)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *PostgresStore) AddRevocation(ctx context.Context, entry domain.RevocationEntry) (int64, error) {
	var seq int64
	err := s.pool.QueryRow(ctx,
		`INSERT INTO revocation_entries (license_id, activation_id, reason, revoked_by, revoked_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5)
		 ON CONFLICT (license_id) DO UPDATE SET reason = EXCLUDED.reason
		 RETURNING revocation_seq`,
		entry.LicenseID, entry.ActivationID, entry.Reason, entry.RevokedBy, entry.RevokedAt).Scan(&seq)
	return seq, err
}

func (s *PostgresStore) GetMaxRevocationSeq(ctx context.Context) (int64, error) {
	var seq int64
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(revocation_seq), 0) FROM revocation_entries`).Scan(&seq)
	return seq, err
}

func (s *PostgresStore) IsLicenseRevoked(ctx context.Context, licID string) (bool, int64, error) {
	var seq int64
	err := s.pool.QueryRow(ctx, `SELECT revocation_seq FROM revocation_entries WHERE license_id = $1::uuid`, licID).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		maxSeq, _ := s.GetMaxRevocationSeq(ctx)
		return false, maxSeq, nil
	}
	if err != nil {
		return false, 0, err
	}
	return true, seq, nil
}

func (s *PostgresStore) AppendAuditLog(ctx context.Context, log domain.AuditLog) error {
	if log.EventTime.IsZero() {
		log.EventTime = time.Now().UTC()
	}
	beforeB, _ := json.Marshal(log.BeforeState)
	afterB, _ := json.Marshal(log.AfterState)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", log.EventTime.Format(time.RFC3339Nano), log.ActorID, log.Action, log.ResourceID)))
	log.EntryHash = hex.EncodeToString(sum[:])
	_, err := s.pool.Exec(ctx,
		`INSERT INTO audit_logs (event_time, actor_type, actor_id, action, resource_type, resource_id, client_ip, trace_id, before_state, after_state, entry_hash)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11)`,
		log.EventTime, log.ActorType, log.ActorID, log.Action, log.ResourceType, log.ResourceID, log.ClientIP, log.TraceID, string(beforeB), string(afterB), log.EntryHash)
	return err
}

func (s *PostgresStore) ListAuditLogs(ctx context.Context, resourceID string, limit int) ([]domain.AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT id, event_time, actor_type, actor_id, action, resource_type, resource_id, client_ip, trace_id, before_state, after_state, entry_hash FROM audit_logs`
	var args []any
	if resourceID != "" {
		q += ` WHERE resource_id = $1 ORDER BY id DESC LIMIT $2`
		args = append(args, resourceID, limit)
	} else {
		q += ` ORDER BY id DESC LIMIT $1`
		args = append(args, limit)
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditLog
	for rows.Next() {
		var l domain.AuditLog
		var bb, ab []byte
		if err := rows.Scan(&l.ID, &l.EventTime, &l.ActorType, &l.ActorID, &l.Action, &l.ResourceType, &l.ResourceID, &l.ClientIP, &l.TraceID, &bb, &ab, &l.EntryHash); err != nil {
			return nil, err
		}
		if len(bb) > 0 && string(bb) != "null" {
			_ = json.Unmarshal(bb, &l.BeforeState)
		}
		if len(ab) > 0 && string(ab) != "null" {
			_ = json.Unmarshal(ab, &l.AfterState)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetDashboardMetrics(ctx context.Context) (*domain.DashboardMetrics, error) {
	m := &domain.DashboardMetrics{StatusBreakdown: make(map[string]int)}
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM products`).Scan(&m.TotalProducts)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM customers`).Scan(&m.TotalCustomers)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM licenses`).Scan(&m.TotalLicenses)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM license_activations WHERE status = 'ACTIVE'`).Scan(&m.ActiveDevices)

	rows, err := s.pool.Query(ctx, `SELECT status, COUNT(*) FROM licenses GROUP BY status`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var st string
			var cnt int
			if rows.Scan(&st, &cnt) == nil {
				m.StatusBreakdown[st] = cnt
				if st == domain.LicStatusActive || st == domain.LicStatusIssued {
					m.ActiveLicenses += cnt
				}
				if st == domain.LicStatusRevoked {
					m.RevokedLicenses = cnt
				}
			}
		}
	}
	soonRows, err := s.pool.Query(ctx, licenseSelectSQL+` WHERE l.status IN ('ACTIVE','ISSUED') AND l.expires_at IS NOT NULL AND l.expires_at > NOW() AND l.expires_at <= NOW() + INTERVAL '30 days' ORDER BY l.expires_at ASC LIMIT 10`)
	if err == nil {
		defer soonRows.Close()
		for soonRows.Next() {
			if l, err := scanLicenseRow(soonRows); err == nil {
				m.ExpiringSoonList = append(m.ExpiringSoonList, *l)
			}
		}
		m.ExpiringSoonCount = len(m.ExpiringSoonList)
	}
	m.RecentAuditLogs, _ = s.ListAuditLogs(ctx, "", 10)
	return m, nil
}
