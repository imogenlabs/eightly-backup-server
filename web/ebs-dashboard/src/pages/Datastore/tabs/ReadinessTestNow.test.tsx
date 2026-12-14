import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AuthProvider, useAuth } from '../../../contexts/AuthContext';
import type { ReadinessReport } from '../../../services/api';
import ReadinessTab from './ReadinessTab';

const REPORT: ReadinessReport = {
  datastore: 'main',
  answer: 'no',
  line: 'laptop: no test restore in the last 7 days',
  sample_checked_count: 0,
  machines: [],
};

function stub(role: string) {
  const posts: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/auth/status') return Response.json({ success: true, configured: true });
      if (url === '/api/auth/me') return Response.json({ success: true, data: { id: 'u1', username: 'owner', role } });
      if (url.startsWith('/api/readiness/')) return Response.json({ success: true, data: REPORT });
      if (url === '/api/datastores/main/recovery-check' && method === 'POST') {
        posts.push(url);
        return Response.json({ success: true, data: { started: true } }, { status: 202 });
      }
      throw new Error(`Unexpected request: ${method} ${url}`);
    }),
  );
  return posts;
}

function renderTab() {
  function Authed() {
    const { status } = useAuth();
    return status === 'authenticated' ? <ReadinessTab name="main" /> : null;
  }
  return render(
    <AuthProvider>
      <Authed />
    </AuthProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Test restore now', () => {
  it('lets an admin start a test restore and says where the result appears', async () => {
    const posts = stub('admin');
    renderTab();
    fireEvent.click(await screen.findByRole('button', { name: /test restore now/i }));
    await waitFor(() => expect(posts).toEqual(['/api/datastores/main/recovery-check']));
    expect(await screen.findByText(/the result appears here when it finishes/i)).toBeTruthy();
  });

  it('is not offered to someone who is not an admin', async () => {
    stub('user');
    renderTab();
    await screen.findByText(REPORT.line);
    expect(screen.queryByRole('button', { name: /test restore now/i })).toBeNull();
  });
});
