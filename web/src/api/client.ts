import axios from 'axios';
import type {
  AuditLog,
  Customer,
  DashboardMetrics,
  License,
  LicenseActivation,
  LicenseArtifact,
  Product,
  ProductFeature,
  ProductKey,
} from '../types/models';

const api = axios.create({
  baseURL: '/api/v1/admin',
  timeout: 15000,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('lg_admin_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401 && !window.location.pathname.includes('/login')) {
      localStorage.removeItem('lg_admin_token');
      window.location.href = '/login';
    }
    return Promise.reject(err);
  },
);

export const adminApi = {
  login: async (username: string, password: string) => {
    const { data } = await api.post<{ token: string; user: { username: string; role_code: string } }>('/auth/login', {
      username,
      password,
    });
    return data;
  },
  getDashboardMetrics: async () => (await api.get<DashboardMetrics>('/dashboard/metrics')).data,

  // Products
  listProducts: async () => (await api.get<{ items: Product[] }>('/products')).data.items ?? [],
  createProduct: async (payload: { code: string; name: string; description: string }) =>
    (await api.post<{ product: Product; initial_key: ProductKey }>('/products', payload)).data,
  listProductKeys: async (productId: string) =>
    (await api.get<{ items: ProductKey[] }>(`/products/${productId}/keys`)).data.items ?? [],
  rotateProductKey: async (productId: string) =>
    (await api.post<{ new_key: ProductKey }>(`/products/${productId}/keys/rotate`)).data.new_key,
  listFeatures: async (productId: string) =>
    (await api.get<{ items: ProductFeature[] }>(`/products/${productId}/features`)).data.items ?? [],
  upsertFeature: async (
    productId: string,
    payload: { feature_key: string; display_name: string; value_type: 'BOOLEAN' | 'INTEGER'; default_value: unknown; description?: string },
  ) => (await api.post<ProductFeature>(`/products/${productId}/features`, payload)).data,

  // Customers
  listCustomers: async () => (await api.get<{ items: Customer[] }>('/customers')).data.items ?? [],
  createCustomer: async (payload: { code: string; name: string; contact_name?: string; contact_email?: string; contact_phone?: string }) =>
    (await api.post<Customer>('/customers', payload)).data,

  // Licenses
  listLicenses: async (params?: { status?: string; product_id?: string }) =>
    (await api.get<{ items: License[] }>('/licenses', { params })).data.items ?? [],
  createLicense: async (payload: {
    product_id: string;
    customer_id: string;
    edition: string;
    mode: string;
    duration_days?: number;
    maintenance_days?: number;
    max_activations: number;
    rehost_limit: number;
    features: Record<string, boolean>;
    quotas: Record<string, number>;
    remark?: string;
  }) => (await api.post<{ license: License; plain_license_key: string }>('/licenses', payload)).data,
  renewLicense: async (id: string, payload: { extend_days?: number; maintenance_until?: string }) =>
    (await api.post<License>(`/licenses/${id}/renew`, payload)).data,
  updateEntitlements: async (
    id: string,
    payload: { features?: Record<string, boolean>; quotas?: Record<string, number>; max_activations?: number },
  ) => (await api.post<License>(`/licenses/${id}/entitlements`, payload)).data,
  suspendLicense: async (id: string, reason: string) =>
    (await api.post<License>(`/licenses/${id}/suspend`, { reason })).data,
  resumeLicense: async (id: string) => (await api.post<License>(`/licenses/${id}/resume`, {})).data,
  revokeLicense: async (id: string, reason: string) =>
    (await api.post<License>(`/licenses/${id}/revoke`, { reason })).data,
  resetLicenseKey: async (id: string) =>
    (await api.post<{ license: License; plain_license_key: string }>(`/licenses/${id}/reset-key`, {})).data,
  offlineIssue: async (license_id: string, machine_request: string) =>
    (await api.post<{ license_pem: string; activation_id: string }>('/licenses/offline-issue', { license_id, machine_request })).data,
  verifyRehostReceipt: async (id: string, receipt: string) =>
    (await api.post<License>(`/licenses/${id}/rehost-verify`, { receipt })).data,
  listActivations: async (id: string) =>
    (await api.get<{ items: LicenseActivation[] }>(`/licenses/${id}/activations`)).data.items ?? [],
  listArtifacts: async (id: string) =>
    (await api.get<{ items: LicenseArtifact[] }>(`/licenses/${id}/artifacts`)).data.items ?? [],
  forceRevokeActivation: async (actId: string) =>
    (await api.post<License>(`/activations/${actId}/force-revoke`, {})).data,

  // Audit
  listAuditLogs: async (resourceId?: string) =>
    (await api.get<{ items: AuditLog[] }>('/audit-logs', { params: { resource_id: resourceId || undefined, limit: 200 } })).data.items ?? [],
};
