import {
  CameraOutlined,
  CopyOutlined,
  DownloadOutlined,
  KeyOutlined,
  PlusOutlined,
  QrcodeOutlined,
  SafetyCertificateOutlined,
  StopOutlined,
} from '@ant-design/icons';
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Divider,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
  Upload,
  message,
} from 'antd';
import dayjs from 'dayjs';
import jsQR from 'jsqr';
import { useEffect, useRef, useState } from 'react';
import { adminApi } from '../api/client';
import type { Customer, License, LicenseActivation, LicenseArtifact, Product } from '../types/models';

const PEM_BEGIN = '-----BEGIN LICENGUARD LICENSE-----';
const PEM_END = '-----END LICENGUARD LICENSE-----';

function wrapTokenToPem(token: string): string {
  const trimmed = (token || '').trim();
  if (!trimmed) return '';
  if (trimmed.includes(PEM_BEGIN)) return trimmed;
  const lines: string[] = [PEM_BEGIN];
  for (let i = 0; i < trimmed.length; i += 76) {
    lines.push(trimmed.slice(i, i + 76));
  }
  lines.push(PEM_END);
  return lines.join('\n');
}

function triggerDownloadText(filename: string, content: string) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const statusColors: Record<string, string> = {
  ISSUED: 'blue',
  ACTIVE: 'green',
  SUSPENDED: 'orange',
  EXPIRED: 'default',
  REVOKED: 'red',
};

export function LicensesPage() {
  const [licenses, setLicenses] = useState<License[]>([]);
  const [products, setProducts] = useState<Product[]>([]);
  const [customers, setCustomers] = useState<Customer[]>([]);
  const [createOpen, setCreateOpen] = useState(false);
  const [issuedPlainKey, setIssuedPlainKey] = useState<string | null>(null);
  const [detailLic, setDetailLic] = useState<License | null>(null);
  const [activations, setActivations] = useState<LicenseActivation[]>([]);
  const [artifacts, setArtifacts] = useState<LicenseArtifact[]>([]);
  const [reqJson, setReqJson] = useState('');
  const [issuedPem, setIssuedPem] = useState('');
  const [receiptJson, setReceiptJson] = useState('');
  const [drawerPlainKey, setDrawerPlainKey] = useState<string | null>(null);
  const [cameraOpen, setCameraOpen] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const [form] = Form.useForm();

  const reload = async () => {
    const [l, p, c] = await Promise.all([
      adminApi.listLicenses(),
      adminApi.listProducts(),
      adminApi.listCustomers(),
    ]);
    setLicenses(l);
    setProducts(p);
    setCustomers(c);
  };

  useEffect(() => {
    reload();
  }, []);

  const stopCameraScan = () => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setCameraOpen(false);
  };

  useEffect(() => {
    return () => stopCameraScan();
  }, []);

  const startCameraScan = async () => {
    if (!navigator.mediaDevices?.getUserMedia) {
      message.error('当前浏览器不支持摄像头扫码，请使用「上传二维码图片」');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      streamRef.current = stream;
      setCameraOpen(true);
      window.setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          videoRef.current.play().catch(() => undefined);
        }
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        scanTimerRef.current = window.setInterval(() => {
          const video = videoRef.current;
          if (!video || !ctx || video.readyState !== video.HAVE_ENOUGH_DATA) return;
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const decoded = jsQR(imgData.data, imgData.width, imgData.height);
          if (decoded?.data) {
            setReqJson(decoded.data);
            message.success('二维码扫码解析成功');
            stopCameraScan();
          }
        }, 250);
      }, 150);
    } catch {
      message.error('无法打开摄像头，请检查权限或改用「上传二维码图片」');
    }
  };

  const handleQrImageUpload = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(img, 0, 0);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imgData.data, imgData.width, imgData.height);
        if (decoded?.data) {
          setReqJson(decoded.data);
          message.success('已从二维码图片解析机器请求 JSON');
        } else {
          message.error('未在图片中识别到有效二维码');
        }
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
    return false;
  };

  const openDetail = async (lic: License, preserveOutputs = false) => {
    setDetailLic(lic);
    if (!preserveOutputs) {
      setIssuedPem('');
      setDrawerPlainKey(null);
    }
    const [acts, arts] = await Promise.all([adminApi.listActivations(lic.id), adminApi.listArtifacts(lic.id)]);
    setActivations(acts);
    setArtifacts(arts);
  };

  const handleCreate = async (values: {
    product_id: string;
    customer_id: string;
    edition: string;
    mode: string;
    duration_days: number;
    maintenance_days: number;
    max_activations: number;
    rehost_limit: number;
    features_json: string;
    quotas_json: string;
    remark?: string;
  }) => {
    let features: Record<string, boolean> = {};
    let quotas: Record<string, number> = {};
    try {
      if (values.features_json?.trim()) features = JSON.parse(values.features_json);
      if (values.quotas_json?.trim()) quotas = JSON.parse(values.quotas_json);
    } catch {
      message.error('Features 或 Quotas JSON 格式无效');
      return;
    }
    const res = await adminApi.createLicense({
      product_id: values.product_id,
      customer_id: values.customer_id,
      edition: values.edition,
      mode: values.mode,
      duration_days: values.duration_days,
      maintenance_days: values.maintenance_days,
      max_activations: values.max_activations,
      rehost_limit: values.rehost_limit,
      features,
      quotas,
      remark: values.remark,
    });
    setIssuedPlainKey(res.plain_license_key);
    setCreateOpen(false);
    form.resetFields();
    reload();
  };

  const handleOfflineIssue = async () => {
    if (!detailLic || !reqJson.trim()) return;
    const res = await adminApi.offlineIssue(detailLic.id, reqJson);
    setIssuedPem(res.license_pem);
    message.success('离线证书 .lic 签发成功');
    await openDetail(detailLic, true);
    reload();
  };

  const handleResetKey = async () => {
    if (!detailLic) return;
    const res = await adminApi.resetLicenseKey(detailLic.id);
    setDetailLic(res.license);
    setDrawerPlainKey(res.plain_license_key);
    setIssuedPlainKey(res.plain_license_key);
    message.success('激活码已重置，请立即复制保存新密钥');
    reload();
  };

  const handleVerifyReceipt = async () => {
    if (!detailLic || !receiptJson.trim()) return;
    const updated = await adminApi.verifyRehostReceipt(detailLic.id, receiptJson);
    message.success('离线换机回执核销成功，席位已释放');
    setReceiptJson('');
    setDetailLic(updated);
    openDetail(updated);
    reload();
  };

  const downloadLic = () => {
    if (!issuedPem || !detailLic) return;
    triggerDownloadText(`${detailLic.lic_no}.lic`, issuedPem);
  };

  return (
    <Card
      title="授权发证与生命周期管理"
      extra={
        <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
          签发新授权
        </Button>
      }
    >
      {issuedPlainKey && (
        <Alert
          type="success"
          showIcon
          closable
          style={{ marginBottom: 16 }}
          onClose={() => setIssuedPlainKey(null)}
          message="授权签发成功（明文激活码仅展示一次，请妥善保存交付客户）"
          description={<Typography.Text copyable strong code>{issuedPlainKey}</Typography.Text>}
        />
      )}

      <Table
        rowKey="id"
        dataSource={licenses}
        columns={[
          { title: '单号', dataIndex: 'lic_no' },
          { title: '激活码前缀', dataIndex: 'license_key_prefix', render: (v) => <Typography.Text code>{v}</Typography.Text> },
          { title: '产品', dataIndex: 'product_code' },
          { title: '客户', dataIndex: 'customer_name' },
          { title: '模式', dataIndex: 'mode', render: (v) => <Tag>{v}</Tag> },
          { title: '状态', dataIndex: 'status', render: (v) => <Tag color={statusColors[v] || 'default'}>{v}</Tag> },
          {
            title: '席位',
            render: (_, r) => `${r.current_activations} / ${r.max_activations}`,
          },
          {
            title: '到期时间',
            dataIndex: 'expires_at',
            render: (v) => (v ? dayjs(v).format('YYYY-MM-DD') : '永久'),
          },
          {
            title: '操作',
            render: (_, r) => (
              <Button size="small" onClick={() => openDetail(r)}>
                管理 / 离线签发
              </Button>
            ),
          },
        ]}
      />

      <Modal title="签发新授权" width={640} open={createOpen} onCancel={() => setCreateOpen(false)} onOk={() => form.submit()}>
        <Form
          form={form}
          layout="vertical"
          onFinish={handleCreate}
          initialValues={{
            edition: 'ENTERPRISE',
            mode: 'HYBRID',
            duration_days: 365,
            maintenance_days: 365,
            max_activations: 3,
            rehost_limit: 3,
            features_json: '{"ai_copilot": true, "audit_export": true}',
            quotas_json: '{"max_users": 200}',
          }}
        >
          <Space style={{ width: '100%' }} size="middle">
            <Form.Item name="product_id" label="产品" rules={[{ required: true }]} style={{ width: 280 }}>
              <Select options={products.map((p) => ({ value: p.id, label: `${p.code} (${p.name})` }))} />
            </Form.Item>
            <Form.Item name="customer_id" label="客户" rules={[{ required: true }]} style={{ width: 280 }}>
              <Select options={customers.map((c) => ({ value: c.id, label: `${c.code} - ${c.name}` }))} />
            </Form.Item>
          </Space>
          <Space size="middle">
            <Form.Item name="mode" label="运行模式">
              <Select
                style={{ width: 160 }}
                options={[
                  { value: 'HYBRID', label: 'HYBRID (混合宽限)' },
                  { value: 'ONLINE', label: 'ONLINE (纯在线)' },
                  { value: 'OFFLINE', label: 'OFFLINE (纯离线)' },
                ]}
              />
            </Form.Item>
            <Form.Item name="edition" label="版本级别">
              <Input style={{ width: 160 }} />
            </Form.Item>
            <Form.Item name="duration_days" label="有效天数">
              <InputNumber min={1} />
            </Form.Item>
            <Form.Item name="maintenance_days" label="维保天数">
              <InputNumber min={1} />
            </Form.Item>
          </Space>
          <Space size="middle">
            <Form.Item name="max_activations" label="最大设备席位">
              <InputNumber min={1} />
            </Form.Item>
            <Form.Item name="rehost_limit" label="允许换机次数">
              <InputNumber min={0} />
            </Form.Item>
          </Space>
          <Form.Item name="features_json" label="功能开关 JSON (features)">
            <Input.TextArea rows={2} />
          </Form.Item>
          <Form.Item name="quotas_json" label="配额限制 JSON (quotas)">
            <Input.TextArea rows={2} />
          </Form.Item>
          <Form.Item name="remark" label="备注">
            <Input />
          </Form.Item>
        </Form>
      </Modal>

      <Drawer
        width={840}
        title={detailLic ? `授权详情：${detailLic.lic_no}` : ''}
        open={!!detailLic}
        onClose={() => {
          stopCameraScan();
          setDetailLic(null);
        }}
      >
        {drawerPlainKey && (
          <Alert
            type="success"
            showIcon
            closable
            style={{ marginBottom: 16 }}
            onClose={() => setDrawerPlainKey(null)}
            message="新激活码已生成（仅展示一次，旧激活码已立即失效）"
            description={<Typography.Text copyable strong code>{drawerPlainKey}</Typography.Text>}
          />
        )}
        {detailLic && (
          <Tabs
            items={[
              {
                key: 'info',
                label: '基本信息与生命周期',
                children: (
                  <>
                    <Descriptions bordered size="small" column={2}>
                      <Descriptions.Item label="单号">{detailLic.lic_no}</Descriptions.Item>
                      <Descriptions.Item label="状态"><Tag color={statusColors[detailLic.status]}>{detailLic.status}</Tag></Descriptions.Item>
                      <Descriptions.Item label="产品">{detailLic.product_code}</Descriptions.Item>
                      <Descriptions.Item label="客户">{detailLic.customer_name}</Descriptions.Item>
                      <Descriptions.Item label="席位占用">{detailLic.current_activations} / {detailLic.max_activations}</Descriptions.Item>
                      <Descriptions.Item label="换机次数">{detailLic.rehost_count} / {detailLic.rehost_limit}</Descriptions.Item>
                      <Descriptions.Item label="修订版本">Rev {detailLic.revision}</Descriptions.Item>
                      <Descriptions.Item label="到期时间">{detailLic.expires_at ? dayjs(detailLic.expires_at).format('YYYY-MM-DD HH:mm') : '永久'}</Descriptions.Item>
                      <Descriptions.Item label="功能开关" span={2}><code>{JSON.stringify(detailLic.features)}</code></Descriptions.Item>
                      <Descriptions.Item label="配额限制" span={2}><code>{JSON.stringify(detailLic.quotas)}</code></Descriptions.Item>
                    </Descriptions>
                    <Divider />
                    <Space wrap>
                      <Button
                        onClick={async () => {
                          const u = await adminApi.renewLicense(detailLic.id, { extend_days: 365 });
                          setDetailLic(u);
                          message.success('已续期 365 天');
                          reload();
                        }}
                      >
                        续期 365 天
                      </Button>
                      {detailLic.status === 'ACTIVE' && (
                        <Button
                          onClick={async () => {
                            const u = await adminApi.suspendLicense(detailLic.id, '管理员暂停');
                            setDetailLic(u);
                            reload();
                          }}
                        >
                          冻结暂停
                        </Button>
                      )}
                      {detailLic.status === 'SUSPENDED' && (
                        <Button
                          type="primary"
                          onClick={async () => {
                            const u = await adminApi.resumeLicense(detailLic.id);
                            setDetailLic(u);
                            reload();
                          }}
                        >
                          恢复使用
                        </Button>
                      )}
                      {detailLic.status !== 'REVOKED' && (
                        <Popconfirm
                          title="确认重置激活码？"
                          description="将生成全新的明文激活码，旧激活码将立即失效，已绑定设备的席位不受影响。"
                          onConfirm={handleResetKey}
                        >
                          <Button icon={<KeyOutlined />}>重置激活码</Button>
                        </Popconfirm>
                      )}
                      {detailLic.status !== 'REVOKED' && (
                        <Popconfirm
                          title="确认永久吊销该授权？吊销后不可恢复。"
                          onConfirm={async () => {
                            const u = await adminApi.revokeLicense(detailLic.id, '管理员吊销');
                            setDetailLic(u);
                            message.warning('授权已永久吊销');
                            reload();
                          }}
                        >
                          <Button danger icon={<StopOutlined />}>永久吊销</Button>
                        </Popconfirm>
                      )}
                    </Space>
                  </>
                ),
              },
              {
                key: 'offline',
                label: '离线签发 (.lic) & 换机核销',
                children: (
                  <Space direction="vertical" style={{ width: '100%' }} size="middle">
                    <Typography.Text strong>1. 粘贴客户内网导出的 machine.req JSON 或扫码解析签发离线证书：</Typography.Text>
                    <Space wrap>
                      <Upload accept="image/*" showUploadList={false} beforeUpload={handleQrImageUpload}>
                        <Button icon={<QrcodeOutlined />}>上传二维码图片解析</Button>
                      </Upload>
                      {!cameraOpen ? (
                        <Button icon={<CameraOutlined />} onClick={startCameraScan}>
                          摄像头扫码解析
                        </Button>
                      ) : (
                        <Button danger onClick={stopCameraScan}>
                          停止扫码
                        </Button>
                      )}
                    </Space>
                    {cameraOpen && (
                      <div style={{ border: '1px solid #d9d9d9', borderRadius: 8, overflow: 'hidden', maxWidth: 360 }}>
                        <video ref={videoRef} style={{ width: '100%', display: 'block' }} muted playsInline />
                      </div>
                    )}
                    <Input.TextArea rows={6} value={reqJson} onChange={(e) => setReqJson(e.target.value)} placeholder='粘贴 Client SDK ExportMachineRequestJson() 输出内容，或点击上方扫码解析' />
                    <Button type="primary" icon={<SafetyCertificateOutlined />} onClick={handleOfflineIssue}>
                      签名生成 .lic 离线证书
                    </Button>
                    {issuedPem && (
                      <Card size="small" title="已签发离线证书" extra={<Button size="small" onClick={downloadLic}>下载 .lic 文件</Button>}>
                        <Input.TextArea rows={5} readOnly value={issuedPem} />
                      </Card>
                    )}
                    <Divider />
                    <Typography.Text strong>2. 离线换机解绑回执核销（释放旧设备席位）：</Typography.Text>
                    <Input.TextArea rows={4} value={receiptJson} onChange={(e) => setReceiptJson(e.target.value)} placeholder='粘贴 Client SDK DeactivateOfflineJson() 产出的 .receipt JSON' />
                    <Button onClick={handleVerifyReceipt}>核销回执并释放席位</Button>
                  </Space>
                ),
              },
              {
                key: 'activations',
                label: `绑定设备 (${activations.length})`,
                children: (
                  <Table
                    rowKey="id"
                    size="small"
                    dataSource={activations}
                    columns={[
                      { title: '主机名', dataIndex: 'hostname' },
                      { title: '环境', dataIndex: 'env' },
                      { title: '状态', dataIndex: 'status', render: (v) => <Tag color={v === 'ACTIVE' ? 'green' : 'default'}>{v}</Tag> },
                      { title: '最近 IP', dataIndex: 'last_ip' },
                      { title: '最近心跳', dataIndex: 'last_heartbeat_at', render: (v) => dayjs(v).format('MM-DD HH:mm:ss') },
                      {
                        title: '操作',
                        render: (_, a) =>
                          a.status === 'ACTIVE' ? (
                            <Button
                              size="small"
                              danger
                              onClick={async () => {
                                await adminApi.forceRevokeActivation(a.id);
                                message.success('已强退该设备席位');
                                openDetail(detailLic);
                                reload();
                              }}
                            >
                              强退
                            </Button>
                          ) : null,
                      },
                    ]}
                  />
                ),
              },
              {
                key: 'artifacts',
                label: `签发快照 (${artifacts.length})`,
                children: (
                  <Table
                    rowKey="id"
                    size="small"
                    dataSource={artifacts}
                    columns={[
                      { title: 'Rev', dataIndex: 'revision' },
                      { title: '类型', dataIndex: 'artifact_type' },
                      { title: 'KID', dataIndex: 'kid' },
                      { title: 'SHA-256', dataIndex: 'payload_sha256', ellipsis: true },
                      { title: '签发时间', dataIndex: 'created_at', render: (v) => dayjs(v).format('YYYY-MM-DD HH:mm') },
                      {
                        title: '操作',
                        render: (_, art) =>
                          art.signed_token ? (
                            <Space size="small">
                              <Button
                                size="small"
                                icon={<CopyOutlined />}
                                onClick={async () => {
                                  await navigator.clipboard.writeText(wrapTokenToPem(art.signed_token));
                                  message.success('已复制 .lic PEM 内容');
                                }}
                              >
                                复制 PEM
                              </Button>
                              <Button
                                size="small"
                                type="primary"
                                ghost
                                icon={<DownloadOutlined />}
                                onClick={() => {
                                  const licNo = detailLic?.lic_no ?? 'license';
                                  triggerDownloadText(`${licNo}-rev${art.revision}.lic`, wrapTokenToPem(art.signed_token));
                                }}
                              >
                                下载 .lic
                              </Button>
                            </Space>
                          ) : null,
                      },
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </Drawer>
    </Card>
  );
}
