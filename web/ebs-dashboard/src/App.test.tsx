import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import App from './App';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { SetupPage } from './components/auth/SetupPage';

function mockServer(configured: boolean) {
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/auth/status') {
      return Response.json({ success: true, configured });
    }
    if (path === '/api/auth/me') {
      return Response.json(
        { error: configured ? 'not logged in' : 'server not initialized: complete first-boot setup' },
        { status: configured ? 401 : 503 },
      );
    }
    if (path === '/api/auth/setup' && init?.method === 'POST') {
      const account = JSON.parse(init.body as string);
      if (account.username === 'owner' && account.password === 'test-password') {
        return Response.json({
          success: true,
          data: { id: 'owner-id', username: 'owner', role: 'admin', status: 'active', must_change_password: false },
        });
      }
    }
    throw new Error(`Unexpected request: ${path}`);
  }));
}

afterEach(() => vi.unstubAllGlobals());

describe('first-run authentication', () => {
  it('shows SetupPage when status says the server is unconfigured', async () => {
    mockServer(false);
    render(<App />);

    expect(await screen.findByRole('button', { name: 'Create Admin Account' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Sign in' })).toBeNull();
  });

  it('offers sign in on a configured server without a session', async () => {
    mockServer(true);
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('heading', { name: 'Sign in to EBS' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Create Admin Account' })).toBeNull();
  });

  it('creates the owner from the setup form and signs them in', async () => {
    mockServer(false);
    function SetupSession() {
      const { status, user } = useAuth();
      if (status === 'unconfigured') return <SetupPage />;
      return <output aria-label="Signed-in user">{user?.username}</output>;
    }
    render(<AuthProvider><SetupSession /></AuthProvider>);

    await screen.findByRole('button', { name: 'Create Admin Account' });
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'owner' } });
    fireEvent.change(screen.getByLabelText('Password', { exact: true }), { target: { value: 'test-password' } });
    fireEvent.change(screen.getByLabelText('Confirm Password'), { target: { value: 'test-password' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create Admin Account' }));

    expect(await screen.findByText('owner', { selector: 'output' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Create Admin Account' })).toBeNull();
  });
});

describe('agent enrollment navigation', () => {
  it('opens Security > Agents for an admin', async () => {
    window.history.replaceState({}, '', '/security/agents');
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      if (path === '/api/auth/status') return Response.json({ success: true, configured: true });
      if (path === '/api/auth/me') return Response.json({ success: true, data: { id: 'owner-id', username: 'owner', role: 'admin' } });
      if (path === '/api/agents/enroll-tokens') return Response.json({ success: true, data: [] });
      if (path === '/api/config/fingerprint') return Response.json({ success: true, data: { fingerprint: 'a'.repeat(64), enabled: true } });
      if (path === '/api/system/version') return Response.json({ version: 'test' });
      if (path === '/api/node/status') return Response.json({ success: true, data: { uptime: '1h' } });
      throw new Error(`Unexpected request: ${path}`);
    }));

    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Agents' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Security' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Agents' }).getAttribute('href')).toBe('/security/agents');
    window.history.replaceState({}, '', '/');
  });
});
