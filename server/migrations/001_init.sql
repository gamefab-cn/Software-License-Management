-- LicenGuard PostgreSQL 16 Schema Migration 001
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. 产品定义表
CREATE TABLE IF NOT EXISTS products (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(128) NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    default_alg     VARCHAR(32) NOT NULL DEFAULT 'Ed25519',
    status          VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. 产品签名密钥元数据表（私钥由 KMS/Vault 或信封加密保护）
CREATE TABLE IF NOT EXISTS product_keys (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id          UUID NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    kid                 VARCHAR(64) NOT NULL UNIQUE,
    algorithm           VARCHAR(32) NOT NULL,
    public_key_pem      TEXT NOT NULL,
    public_key_raw_b64  TEXT NOT NULL,
    kms_key_ref         TEXT NOT NULL,
    status              VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    activated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_product_keys_prod_status ON product_keys(product_id, status);

-- 3. 产品功能模块与配额定义目录表
CREATE TABLE IF NOT EXISTS product_features (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id      UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    feature_key     VARCHAR(64) NOT NULL,
    display_name    VARCHAR(128) NOT NULL,
    value_type      VARCHAR(24) NOT NULL,
    default_value   JSONB NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (product_id, feature_key)
);

-- 4. 授权策略/套餐模板表
CREATE TABLE IF NOT EXISTS license_policies (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id          UUID NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    code                VARCHAR(64) NOT NULL,
    name                VARCHAR(128) NOT NULL,
    edition             VARCHAR(64) NOT NULL,
    default_mode        VARCHAR(24) NOT NULL DEFAULT 'HYBRID',
    duration_days       INT,
    maintenance_days    INT,
    grace_period_sec    INT NOT NULL DEFAULT 604800,
    max_activations     INT NOT NULL DEFAULT 1,
    rehost_limit        INT NOT NULL DEFAULT 3,
    fp_threshold        INT NOT NULL DEFAULT 70,
    features_template   JSONB NOT NULL DEFAULT '{}'::jsonb,
    quotas_template     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (product_id, code)
);

-- 5. 客户信息表
CREATE TABLE IF NOT EXISTS customers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(256) NOT NULL,
    contact_name    VARCHAR(128) NOT NULL DEFAULT '',
    contact_email   VARCHAR(256) NOT NULL DEFAULT '',
    contact_phone   VARCHAR(64) NOT NULL DEFAULT '',
    tags            JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_customers_name ON customers(name);

-- 6. 核心授权主表
CREATE TABLE IF NOT EXISTS licenses (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lic_no                  VARCHAR(64) NOT NULL UNIQUE,
    license_key_hash        VARCHAR(128) NOT NULL UNIQUE,
    license_key_prefix      VARCHAR(32) NOT NULL,
    product_id              UUID NOT NULL REFERENCES products(id),
    customer_id             UUID NOT NULL REFERENCES customers(id),
    policy_id               UUID REFERENCES license_policies(id),
    edition                 VARCHAR(64) NOT NULL,
    mode                    VARCHAR(24) NOT NULL,
    status                  VARCHAR(24) NOT NULL,
    issued_at               TIMESTAMPTZ,
    not_before_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ,
    maintenance_until       TIMESTAMPTZ,
    grace_period_sec        INT NOT NULL DEFAULT 604800,
    max_activations         INT NOT NULL DEFAULT 1,
    current_activations     INT NOT NULL DEFAULT 0,
    rehost_limit            INT NOT NULL DEFAULT 3,
    rehost_count            INT NOT NULL DEFAULT 0,
    features_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    quotas_json             JSONB NOT NULL DEFAULT '{}'::jsonb,
    binding_config_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    revision                INT NOT NULL DEFAULT 1,
    version                 INT NOT NULL DEFAULT 1,
    remark                  TEXT NOT NULL DEFAULT '',
    created_by              UUID,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_activations_non_neg CHECK (current_activations >= 0 AND current_activations <= max_activations)
);
CREATE INDEX IF NOT EXISTS idx_licenses_customer_prod ON licenses(customer_id, product_id);
CREATE INDEX IF NOT EXISTS idx_licenses_status_exp ON licenses(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_licenses_features_gin ON licenses USING GIN (features_json);

-- 7. 设备绑定与激活心跳表
CREATE TABLE IF NOT EXISTS license_activations (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    license_id              UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    device_fingerprint_hash VARCHAR(128) NOT NULL,
    fp_factors_json         JSONB NOT NULL,
    env                     VARCHAR(24) NOT NULL DEFAULT 'PHYSICAL',
    hostname                VARCHAR(256) NOT NULL DEFAULT '',
    os_info                 VARCHAR(128) NOT NULL DEFAULT '',
    app_version             VARCHAR(64) NOT NULL DEFAULT '',
    sdk_version             VARCHAR(32) NOT NULL DEFAULT '',
    last_ip                 VARCHAR(64) NOT NULL DEFAULT '',
    status                  VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    activated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_heartbeat_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deactivated_at          TIMESTAMPTZ,
    deactivation_receipt    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activations_license_status ON license_activations(license_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS uk_active_device_per_license
    ON license_activations(license_id, device_fingerprint_hash)
    WHERE status = 'ACTIVE';

-- 8. 不可变签发产物历史快照表
CREATE TABLE IF NOT EXISTS license_artifacts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    license_id      UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    revision        INT NOT NULL,
    artifact_type   VARCHAR(24) NOT NULL,
    kid             VARCHAR(64) NOT NULL,
    algorithm       VARCHAR(32) NOT NULL,
    payload_json    JSONB NOT NULL,
    signed_token    TEXT NOT NULL,
    payload_sha256  VARCHAR(64) NOT NULL,
    issued_by       UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (license_id, revision, payload_sha256)
);
CREATE INDEX IF NOT EXISTS idx_artifacts_license_rev ON license_artifacts(license_id, revision DESC);

-- 9. 审批流请求表
CREATE TABLE IF NOT EXISTS approval_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_type    VARCHAR(32) NOT NULL,
    license_id      UUID REFERENCES licenses(id),
    applicant_id    UUID NOT NULL,
    approver_id     UUID,
    status          VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    request_payload JSONB NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    decision_note   TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_approval_status_created ON approval_requests(status, created_at DESC);

-- 10. 吊销黑名单与增量序列号表
CREATE SEQUENCE IF NOT EXISTS seq_revocation_global START 1;

CREATE TABLE IF NOT EXISTS revocation_entries (
    revocation_seq  BIGINT PRIMARY KEY DEFAULT nextval('seq_revocation_global'),
    license_id      UUID NOT NULL UNIQUE REFERENCES licenses(id),
    activation_id   UUID REFERENCES license_activations(id),
    reason          VARCHAR(256) NOT NULL,
    revoked_by      UUID NOT NULL,
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. 全链路审计日志表
CREATE TABLE IF NOT EXISTS audit_logs (
    id              BIGSERIAL PRIMARY KEY,
    event_time      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_type      VARCHAR(24) NOT NULL,
    actor_id        VARCHAR(128) NOT NULL,
    action          VARCHAR(64) NOT NULL,
    resource_type   VARCHAR(32) NOT NULL,
    resource_id     VARCHAR(128) NOT NULL,
    client_ip       VARCHAR(64) NOT NULL DEFAULT '',
    trace_id        VARCHAR(64) NOT NULL DEFAULT '',
    before_state    JSONB,
    after_state     JSONB,
    entry_hash      VARCHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_res ON audit_logs(resource_type, resource_id, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(event_time DESC);

-- 12. 后台管理 RBAC 表
CREATE TABLE IF NOT EXISTS sys_roles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code            VARCHAR(32) NOT NULL UNIQUE,
    name            VARCHAR(64) NOT NULL,
    permissions     JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS sys_users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(64) NOT NULL UNIQUE,
    email           VARCHAR(256) NOT NULL UNIQUE,
    password_hash   VARCHAR(256) NOT NULL,
    role_id         UUID NOT NULL REFERENCES sys_roles(id),
    status          VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
