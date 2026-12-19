export interface Product {
  id: string;
  code: string;
  name: string;
  description: string;
  default_alg: string;
  status: string;
  created_at: string;
}

export interface ProductKey {
  id: string;
  product_id: string;
  kid: string;
  algorithm: string;
  public_key_pem: string;
  public_key_raw_b64: string;
  status: 'ACTIVE' | 'VERIFY_ONLY' | 'REVOKED';
  activated_at: string;
  rotated_at?: string;
}

export interface ProductFeature {
  id: string;
  product_id: string;
  feature_key: string;
  display_name: string;
  value_type: 'BOOLEAN' | 'INTEGER';
  default_value: unknown;
  description: string;
}

export interface Customer {
  id: string;
  code: string;
  name: string;
  contact_name: string;
  contact_email: string;
  contact_phone: string;
  tags: string[];
  status: string;
  created_at: string;
}

export interface License {
  id: string;
  lic_no: string;
  license_key_prefix: string;
  product_id: string;
  product_code?: string;
  customer_id: string;
  customer_name?: string;
  edition: string;
  mode: 'ONLINE' | 'HYBRID' | 'OFFLINE';
  status: 'DRAFT' | 'ISSUED' | 'ACTIVE' | 'SUSPENDED' | 'EXPIRED' | 'REVOKED';
  issued_at?: string;
  not_before_at: string;
  expires_at?: string;
  maintenance_until?: string;
  grace_period_sec: number;
  max_activations: number;
  current_activations: number;
  rehost_limit: number;
  rehost_count: number;
  features: Record<string, boolean>;
  quotas: Record<string, number>;
  revision: number;
  remark: string;
  created_at: string;
}

export interface LicenseActivation {
  id: string;
  license_id: string;
  device_fingerprint_hash: string;
  env: string;
  hostname: string;
  os_info: string;
  app_version: string;
  sdk_version: string;
  last_ip: string;
  status: string;
  activated_at: string;
  last_heartbeat_at: string;
}

export interface LicenseArtifact {
  id: string;
  license_id: string;
  revision: number;
  artifact_type: string;
  kid: string;
  algorithm: string;
  signed_token: string;
  payload_sha256: string;
  created_at: string;
}

export interface AuditLog {
  id: number;
  event_time: string;
  actor_type: string;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  client_ip: string;
  entry_hash: string;
}

export interface DashboardMetrics {
  total_products: number;
  total_customers: number;
  total_licenses: number;
  active_licenses: number;
  expiring_soon_count: number;
  revoked_licenses: number;
  active_devices: number;
  status_breakdown: Record<string, number>;
  expiring_soon_list: License[];
  recent_audit_logs: AuditLog[];
}
