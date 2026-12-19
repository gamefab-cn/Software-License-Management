import { Card, Col, Row, Statistic, Table, Tag, Typography } from 'antd';
import dayjs from 'dayjs';
import { useEffect, useState } from 'react';
import { adminApi } from '../api/client';
import type { DashboardMetrics } from '../types/models';

export function DashboardPage() {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);

  useEffect(() => {
    adminApi.getDashboardMetrics().then(setMetrics).catch(() => {});
  }, []);

  return (
    <div>
      <Typography.Title level={4}>运营总览</Typography.Title>
      <Row gutter={16} style={{ marginBottom: 24 }}>
        <Col span={4}>
          <Card><Statistic title="产品总数" value={metrics?.total_products ?? 0} /></Card>
        </Col>
        <Col span={4}>
          <Card><Statistic title="客户总数" value={metrics?.total_customers ?? 0} /></Card>
        </Col>
        <Col span={4}>
          <Card><Statistic title="授权总计" value={metrics?.total_licenses ?? 0} /></Card>
        </Col>
        <Col span={4}>
          <Card><Statistic title="有效授权" value={metrics?.active_licenses ?? 0} valueStyle={{ color: '#16a34a' }} /></Card>
        </Col>
        <Col span={4}>
          <Card><Statistic title="30天内到期" value={metrics?.expiring_soon_count ?? 0} valueStyle={{ color: '#d97706' }} /></Card>
        </Col>
        <Col span={4}>
          <Card><Statistic title="在线绑定设备" value={metrics?.active_devices ?? 0} valueStyle={{ color: '#0284c7' }} /></Card>
        </Col>
      </Row>

      <Row gutter={16}>
        <Col span={12}>
          <Card title="即将到期授权（30 天内）">
            <Table
              rowKey="id"
              size="small"
              pagination={false}
              dataSource={metrics?.expiring_soon_list ?? []}
              columns={[
                { title: '单号', dataIndex: 'lic_no' },
                { title: '产品', dataIndex: 'product_code' },
                { title: '客户', dataIndex: 'customer_name' },
                {
                  title: '到期时间',
                  dataIndex: 'expires_at',
                  render: (v: string) => (v ? dayjs(v).format('YYYY-MM-DD') : '永久'),
                },
              ]}
            />
          </Card>
        </Col>
        <Col span={12}>
          <Card title="最近审计事件">
            <Table
              rowKey="id"
              size="small"
              pagination={false}
              dataSource={metrics?.recent_audit_logs ?? []}
              columns={[
                {
                  title: '时间',
                  dataIndex: 'event_time',
                  render: (v: string) => dayjs(v).format('MM-DD HH:mm:ss'),
                },
                { title: '动作', dataIndex: 'action', render: (v: string) => <Tag color="blue">{v}</Tag> },
                { title: '主体', dataIndex: 'actor_id', ellipsis: true },
                { title: '资源', dataIndex: 'resource_id', ellipsis: true },
              ]}
            />
          </Card>
        </Col>
      </Row>
    </div>
  );
}
