import {
  AppstoreOutlined,
  AuditOutlined,
  DashboardOutlined,
  KeyOutlined,
  LogoutOutlined,
  SafetyCertificateOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { Button, Layout, Menu, Space, Typography } from 'antd';
import type { ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

const { Header, Sider, Content } = Layout;

export function AppLayout({ children }: { children: ReactNode }) {
  const navigate = useNavigate();
  const location = useLocation();
  const username = localStorage.getItem('lg_admin_user') || 'admin';

  const menuItems = [
    { key: '/', icon: <DashboardOutlined />, label: '运营仪表盘' },
    { key: '/products', icon: <AppstoreOutlined />, label: '产品与密钥' },
    { key: '/customers', icon: <TeamOutlined />, label: '客户管理' },
    { key: '/licenses', icon: <KeyOutlined />, label: '授权与离线发证' },
    { key: '/audit-logs', icon: <AuditOutlined />, label: '审计日志' },
  ];

  const logout = () => {
    localStorage.removeItem('lg_admin_token');
    localStorage.removeItem('lg_admin_user');
    navigate('/login');
  };

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider theme="dark" width={220}>
        <div style={{ padding: '18px 16px', color: '#fff', display: 'flex', alignItems: 'center', gap: 8 }}>
          <SafetyCertificateOutlined style={{ fontSize: 22, color: '#38bdf8' }} />
          <Typography.Text strong style={{ color: '#fff', fontSize: 16 }}>
            LicenGuard
          </Typography.Text>
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[location.pathname]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
        />
      </Sider>
      <Layout>
        <Header
          style={{
            background: '#fff',
            padding: '0 24px',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            borderBottom: '1px solid #f0f0f0',
          }}
        >
          <Typography.Text type="secondary">企业级软件授权管理平台（Ed25519 · 混合模式）</Typography.Text>
          <Space>
            <Typography.Text>操作员：{username}</Typography.Text>
            <Button icon={<LogoutOutlined />} size="small" onClick={logout}>
              退出
            </Button>
          </Space>
        </Header>
        <Content style={{ margin: 24 }}>{children}</Content>
      </Layout>
    </Layout>
  );
}
