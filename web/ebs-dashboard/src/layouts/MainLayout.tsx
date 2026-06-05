import { Outlet } from 'react-router-dom';
import { useState, useEffect } from 'react';
import { systemApi } from '@/services/api';
import Sidebar from './Sidebar';
import Header from './Header';

// Humanize uptime to "22d 9h 16m". Accepts either seconds (number) or Go's
// duration string ("537h16m49.62s"), since /api/health returns the latter.
function formatUptime(value: number | string): string {
  let seconds = 0;
  if (typeof value === 'number') {
    seconds = value;
  } else if (typeof value === 'string') {
    const h = Number(value.match(/(\d+)h/)?.[1] ?? 0);
    const m = Number(value.match(/(\d+)m/)?.[1] ?? 0);
    const s = Math.floor(Number(value.match(/([\d.]+)s/)?.[1] ?? 0));
    seconds = h * 3600 + m * 60 + s;
  }
  if (!seconds || seconds < 0) return '';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const parts: string[] = [];
  if (d) parts.push(`${d}d`);
  if (h) parts.push(`${h}h`);
  if (m || parts.length === 0) parts.push(`${m}m`);
  return parts.join(' ');
}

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
    systemApi.health().then((h) => {
      const raw = h.data?.uptime_raw ?? h.data?.uptime;
      if (raw != null) setSystemUptime(formatUptime(raw));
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
