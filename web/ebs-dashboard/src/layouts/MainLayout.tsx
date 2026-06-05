import { Outlet } from 'react-router-dom';
import { useState, useEffect } from 'react';
import { systemApi } from '@/services/api';
import Sidebar from './Sidebar';
import Header from './Header';

// Shorten a bare git SHA to 12 chars; leave semver / tagged versions as-is.
function formatVersion(v: string): string {
  if (!v) return '';
  return /^[0-9a-f]{13,40}$/i.test(v) ? v.slice(0, 12) : v;
}

export default function MainLayout() {
  const [systemVersion, setSystemVersion] = useState('');
  const [systemUptime, setSystemUptime] = useState('');

  useEffect(() => {
    systemApi.version().then((v) => setSystemVersion(formatVersion(v.version))).catch(() => {});
    // Uptime comes from /api/node/status (already humanized, e.g. "29d 11h 45m")
    // — the same source the dashboard's node chip uses, so they always agree.
    systemApi.nodeStatus().then((res) => {
      if (res.data?.uptime) setSystemUptime(res.data.uptime);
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
