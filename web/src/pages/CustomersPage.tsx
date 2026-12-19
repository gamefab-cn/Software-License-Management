import { PlusOutlined } from '@ant-design/icons';
import { Button, Card, Form, Input, Modal, Table, message } from 'antd';
import dayjs from 'dayjs';
import { useEffect, useState } from 'react';
import { adminApi } from '../api/client';
import type { Customer } from '../types/models';

export function CustomersPage() {
  const [customers, setCustomers] = useState<Customer[]>([]);
  const [open, setOpen] = useState(false);
  const [form] = Form.useForm();

  const reload = async () => setCustomers(await adminApi.listCustomers());
  useEffect(() => {
    reload();
  }, []);

  const handleCreate = async (values: { code: string; name: string; contact_name?: string; contact_email?: string; contact_phone?: string }) => {
    await adminApi.createCustomer(values);
    message.success('客户创建成功');
    setOpen(false);
    form.resetFields();
    reload();
  };

  return (
    <Card title="客户档案管理" extra={<Button type="primary" icon={<PlusOutlined />} onClick={() => setOpen(true)}>新增客户</Button>}>
      <Table
        rowKey="id"
        dataSource={customers}
        columns={[
          { title: '客户编码', dataIndex: 'code' },
          { title: '客户名称', dataIndex: 'name' },
          { title: '联系人', dataIndex: 'contact_name' },
          { title: '邮箱', dataIndex: 'contact_email' },
          { title: '电话', dataIndex: 'contact_phone' },
          { title: '创建时间', dataIndex: 'created_at', render: (v) => dayjs(v).format('YYYY-MM-DD HH:mm') },
        ]}
      />
      <Modal title="新增客户" open={open} onCancel={() => setOpen(false)} onOk={() => form.submit()}>
        <Form form={form} layout="vertical" onFinish={handleCreate}>
          <Form.Item name="code" label="客户编码" rules={[{ required: true }]}><Input placeholder="CUST-001" /></Form.Item>
          <Form.Item name="name" label="企业/客户名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="contact_name" label="联系人"><Input /></Form.Item>
          <Form.Item name="contact_email" label="联系邮箱"><Input /></Form.Item>
          <Form.Item name="contact_phone" label="联系电话"><Input /></Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
