import { Outlet } from 'react-router-dom';
import { useState, useEffect } from 'react';
import { systemApi } from '@/services/api';
import Sidebar from './Sidebar';
import Header from './Header';

export default function MainLayout() {
  const [systemVersion, setSystemVersion] = useState('');
  const [systemUptime, setSystemUptime] = useState('');

  useEffect(() => {
    systemApi.version().then((v) => setSystemVersion(v.version)).catch(() => {});
    systemApi.health().then((h) => {
      if (h.data?.uptime) setSystemUptime(h.data.uptime);
    }).catch(() => {});
  }, []);

  return (
    <div className="flex" style={{ minHeight: '100vh' }}>
      <Sidebar systemVersion={systemVersion} systemUptime={systemUptime} />

      <div
        className="flex-grow flex flex-col"
        style={{
          width: '100%',
          overflowX: 'hidden',
          backgroundColor: 'var(--color-background, var(--background))',
        }}
      >
        <Header systemVersion={systemVersion} systemUptime={systemUptime} />

        <main className="w-full p-4 flex-1">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
