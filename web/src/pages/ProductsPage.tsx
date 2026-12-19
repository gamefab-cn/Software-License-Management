import { CopyOutlined, KeyOutlined, PlusOutlined, SyncOutlined } from '@ant-design/icons';
import { Button, Card, Drawer, Form, Input, Modal, Select, Space, Table, Tag, Typography, message } from 'antd';
import dayjs from 'dayjs';
import { useEffect, useState } from 'react';
import { adminApi } from '../api/client';
import type { Product, ProductFeature, ProductKey } from '../types/models';

export function ProductsPage() {
  const [products, setProducts] = useState<Product[]>([]);
  const [createOpen, setCreateOpen] = useState(false);
  const [selectedProd, setSelectedProd] = useState<Product | null>(null);
  const [keys, setKeys] = useState<ProductKey[]>([]);
  const [features, setFeatures] = useState<ProductFeature[]>([]);
  const [form] = Form.useForm();
  const [featForm] = Form.useForm();

  const reload = async () => {
    setProducts(await adminApi.listProducts());
  };

  useEffect(() => {
    reload();
  }, []);

  const openDetail = async (p: Product) => {
    setSelectedProd(p);
    const [kList, fList] = await Promise.all([adminApi.listProductKeys(p.id), adminApi.listFeatures(p.id)]);
    setKeys(kList);
    setFeatures(fList);
  };

  const handleCreate = async (values: { code: string; name: string; description: string }) => {
    await adminApi.createProduct(values);
    message.success('产品及初始 Ed25519 密钥对已创建');
    setCreateOpen(false);
    form.resetFields();
    reload();
  };

  const handleRotate = async () => {
    if (!selectedProd) return;
    await adminApi.rotateProductKey(selectedProd.id);
    message.success('密钥轮换完成：旧密钥已转为 VERIFY_ONLY');
    setKeys(await adminApi.listProductKeys(selectedProd.id));
  };

  const handleAddFeature = async (values: {
    feature_key: string;
    display_name: string;
    value_type: 'BOOLEAN' | 'INTEGER';
    default_value: string;
  }) => {
    if (!selectedProd) return;
    const parsedDefault =
      values.value_type === 'BOOLEAN' ? values.default_value === 'true' : Number(values.default_value || 0);
    await adminApi.upsertFeature(selectedProd.id, { ...values, default_value: parsedDefault });
    message.success('功能/配额定义已保存');
    featForm.resetFields();
    setFeatures(await adminApi.listFeatures(selectedProd.id));
  };

  const copyText = (text: string) => {
    navigator.clipboard.writeText(text);
    message.success('已复制到剪贴板');
  };

  return (
    <Card
      title="产品与签名密钥管理"
      extra={
        <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
          新增产品
        </Button>
      }
    >
      <Table
        rowKey="id"
        dataSource={products}
        columns={[
          { title: '产品编码', dataIndex: 'code', render: (v) => <Tag color="geekblue">{v}</Tag> },
          { title: '产品名称', dataIndex: 'name' },
          { title: '签名算法', dataIndex: 'default_alg' },
          { title: '描述', dataIndex: 'description' },
          { title: '创建时间', dataIndex: 'created_at', render: (v) => dayjs(v).format('YYYY-MM-DD HH:mm') },
          {
            title: '操作',
            render: (_, row) => (
              <Button size="small" icon={<KeyOutlined />} onClick={() => openDetail(row)}>
                密钥环 & 功能字典
              </Button>
            ),
          },
        ]}
      />

      <Modal title="新增产品" open={createOpen} onCancel={() => setCreateOpen(false)} onOk={() => form.submit()}>
        <Form form={form} layout="vertical" onFinish={handleCreate}>
          <Form.Item name="code" label="产品编码（唯一）" rules={[{ required: true }]}>
            <Input placeholder="例如 DATAV-PRO" />
          </Form.Item>
          <Form.Item name="name" label="产品名称" rules={[{ required: true }]}>
            <Input placeholder="例如 DataV 企业版" />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={2} />
          </Form.Item>
        </Form>
      </Modal>

      <Drawer
        width={760}
        title={selectedProd ? `${selectedProd.name} (${selectedProd.code}) - 密钥与功能配置` : ''}
        open={!!selectedProd}
        onClose={() => setSelectedProd(null)}
      >
        <Space style={{ marginBottom: 12, justifyContent: 'space-between', width: '100%' }}>
          <Typography.Title level={5} style={{ margin: 0 }}>Ed25519 签名密钥环（嵌入客户端 SDK）</Typography.Title>
          <Button icon={<SyncOutlined />} danger onClick={handleRotate}>
            一键轮换密钥
          </Button>
        </Space>
        <Table
          rowKey="id"
          size="small"
          pagination={false}
          dataSource={keys}
          style={{ marginBottom: 24 }}
          columns={[
            { title: 'KID', dataIndex: 'kid' },
            {
              title: '状态',
              dataIndex: 'status',
              render: (s: string) => <Tag color={s === 'ACTIVE' ? 'green' : s === 'VERIFY_ONLY' ? 'orange' : 'red'}>{s}</Tag>,
            },
            {
              title: 'Raw Base64 公钥',
              dataIndex: 'public_key_raw_b64',
              ellipsis: true,
              render: (v: string) => (
                <Space>
                  <Typography.Text code style={{ maxWidth: 220 }} ellipsis>{v}</Typography.Text>
                  <Button size="small" icon={<CopyOutlined />} onClick={() => copyText(v)} />
                </Space>
              ),
            },
          ]}
        />

        <Typography.Title level={5}>功能模块开关与配额字典</Typography.Title>
        <Form form={featForm} layout="inline" onFinish={handleAddFeature} style={{ marginBottom: 16 }}>
          <Form.Item name="feature_key" rules={[{ required: true }]}><Input placeholder="Key (如 ai_copilot)" /></Form.Item>
          <Form.Item name="display_name" rules={[{ required: true }]}><Input placeholder="显示名称" /></Form.Item>
          <Form.Item name="value_type" initialValue="BOOLEAN">
            <Select style={{ width: 110 }} options={[{ value: 'BOOLEAN', label: '布尔开关' }, { value: 'INTEGER', label: '整数配额' }]} />
          </Form.Item>
          <Form.Item name="default_value" initialValue="true"><Input style={{ width: 90 }} placeholder="默认值" /></Form.Item>
          <Button type="primary" htmlType="submit">保存</Button>
        </Form>
        <Table
          rowKey="id"
          size="small"
          pagination={false}
          dataSource={features}
          columns={[
            { title: 'Key', dataIndex: 'feature_key' },
            { title: '名称', dataIndex: 'display_name' },
            { title: '类型', dataIndex: 'value_type' },
            { title: '默认值', dataIndex: 'default_value', render: (v) => String(v) },
          ]}
        />
      </Drawer>
    </Card>
  );
}
