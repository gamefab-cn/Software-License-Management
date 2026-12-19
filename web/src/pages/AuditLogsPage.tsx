import { Card, Input, Space, Table, Tag, Typography } from 'antd';
import dayjs from 'dayjs';
import { useEffect, useState } from 'react';
import { adminApi } from '../api/client';
import type { AuditLog } from '../types/models';

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [resourceFilter, setResourceFilter] = useState('');

  const load = async (resId?: string) => {
    setLogs(await adminApi.listAuditLogs(resId));
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <Card
      title="全链路不可篡改审计日志"
      extra={
        <Space>
          <Input.Search
            placeholder="按资源 ID 过滤"
            allowClear
            value={resourceFilter}
            onChange={(e) => setResourceFilter(e.target.value)}
            onSearch={(v) => load(v)}
            style={{ width: 280 }}
          />
        </Space>
      }
    >
      <Table
        rowKey="id"
        size="small"
        dataSource={logs}
        columns={[
          { title: 'ID', dataIndex: 'id', width: 70 },
          { title: '时间', dataIndex: 'event_time', width: 170, render: (v) => dayjs(v).format('YYYY-MM-DD HH:mm:ss') },
          { title: '动作', dataIndex: 'action', render: (v) => <Tag color="blue">{v}</Tag> },
          { title: '主体类型', dataIndex: 'actor_type' },
          { title: '主体 ID', dataIndex: 'actor_id', ellipsis: true },
          { title: '资源类型', dataIndex: 'resource_type' },
          { title: '资源 ID', dataIndex: 'resource_id', ellipsis: true },
          { title: 'IP', dataIndex: 'client_ip' },
          {
            title: '完整性摘要',
            dataIndex: 'entry_hash',
            ellipsis: true,
            render: (v) => <Typography.Text code>{v}</Typography.Text>,
          },
        ]}
      />
    </Card>
  );
}
