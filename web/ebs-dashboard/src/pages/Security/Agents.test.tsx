import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider, useAuth } from '../../contexts/AuthContext';
import Sidebar from '../../layouts/Sidebar';
import Agents from './Agents';

const fingerprint = 'a'.repeat(64);
const secret = 'ebs-enroll-one-time-secret';
const unused = { name: 'nas', expire: '2099-01-01T12:00:00Z', used: false, used_by: '', comment: '', created_at: '2026-01-01T12:00:00Z' };

function server({ role = 'admin', tokens = [unused], listError = '', createError = '', deleteError = '', tls = true, connection = 'direct', port = '8007', fingerprintError = '' } = {}) {
  let rows = tokens;
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/auth/status') return Response.json({ success: true, configured: true });
    if (path === '/api/auth/me') return Response.json({ success: true, data: { id: 'owner-id', username: 'owner', role } });
    if (path === '/api/config/fingerprint') return Response.json(fingerprintError
      ? { success: false, error: fingerprintError }
      : { success: true, data: { fingerprint: tls ? fingerprint : '', enabled: tls, connection, port } });
    if (path === '/api/agents/enroll-tokens' && init?.method === 'POST') {
      if (createError) return Response.json({ success: false, error: createError }, { status: 400 });
      const body = JSON.parse(init.body as string);
      if (!body.name || body.ttl_minutes !== 60) throw new Error('Invalid enrollment request');
      rows = [...rows, { ...unused, name: body.name }];
      return Response.json({ success: true, data: { token: secret, name: body.name, expire: unused.expire } });
    }
    if (path === '/api/agents/enroll-tokens') return Response.json(listError
      ? { success: false, error: listError }
      : { success: true, data: rows });
    if (path.startsWith('/api/agents/enroll-tokens/') && init?.method === 'DELETE') {
      if (deleteError) return Response.json({ success: false, error: deleteError }, { status: 500 });
      const name = decodeURIComponent(path.slice('/api/agents/enroll-tokens/'.length));
      rows = rows.filter((row) => row.name !== name);
      return Response.json({ success: true, data: { deleted: name } });
    }
    throw new Error(`Unexpected request: ${path}`);
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function renderPage() {
  function Session() {
    const { status } = useAuth();
    return status === 'authenticated' ? <Agents /> : null;
  }
  return render(<AuthProvider><MemoryRouter><Session /></MemoryRouter></AuthProvider>);
}

async function createToken() {
  fireEvent.click(await screen.findByRole('button', { name: 'Add agent' }));
  fireEvent.change(await screen.findByLabelText('Name'), { target: { value: 'laptop' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create token' }));
}

function deferredResponse() {
  let resolve!: (value: Response) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<Response>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

function dismissDialog(method: string) {
  if (method === 'Escape') fireEvent.keyDown(document, { key: 'Escape' });
  else if (method === 'outside') {
    fireEvent.pointerDown(document.body, { pointerType: 'mouse' });
    fireEvent.click(document.body);
  } else fireEvent.click(screen.getByRole('button', { name: method }));
}

beforeEach(() => {
  vi.stubGlobal('location', new URL('https://backup.example:8007/security/agents'));
  vi.stubGlobal('confirm', vi.fn(() => true));
});
afterEach(() => vi.unstubAllGlobals());

describe('Agents', () => {
  it('lists masked tokens with expiry and used state', async () => {
    server({ tokens: [unused, { ...unused, name: 'old', used: true, used_by: 'desktop' }] });
    renderPage();
    const unusedRow = (await screen.findByText('nas')).closest('tr')!;
    expect(within(unusedRow).getByText('Unused')).toBeTruthy();
    expect(within(unusedRow).getByText('••••••••')).toBeTruthy();
    expect(within(unusedRow).getByText(new Date(unused.expire).toLocaleString())).toBeTruthy();
    const usedRow = screen.getByText('old').closest('tr')!;
    expect(within(usedRow).getByText('Used')).toBeTruthy();
    expect(within(usedRow).getByText('desktop')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows an empty state only for a successful empty list', async () => {
    server({ tokens: [] });
    renderPage();
    expect(await screen.findByText('No enrollment tokens yet.')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows a failed list request without claiming the list is empty', async () => {
    server({ listError: 'Access denied' });
    renderPage();
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Access denied');
    expect(screen.queryByText('No enrollment tokens yet.')).toBeNull();
  });

  it.each([
    ['https://backup.example:8007/security/agents', 'backup.example', '8007'],
    ['https://backup.example/security/agents', 'backup.example', '8007'],
    ['http://192.0.2.235/security/agents', '192.0.2.235', '8007'],
    ['https://[fd00::235]:8007/security/agents', 'fd00::235', '8007'],
  ])('shows the one-time enrollment command for %s', async (url, host, port) => {
    vi.stubGlobal('location', new URL(url));
    server();
    renderPage();
    await createToken();
    const command = await screen.findByLabelText('Enrollment command');
    expect((command as HTMLTextAreaElement).value).toBe(`ebs-agent enroll -server ${host} -port ${port} -fingerprint ${fingerprint} -token ${secret} -out /etc/ebs-agent.token`);
    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(screen.queryByLabelText('Enrollment command')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Add agent' }));
    expect(screen.queryByLabelText('Enrollment command')).toBeNull();
    expect((await screen.findByLabelText('Name') as HTMLInputElement).value).toBe('');
  });

  it.each([
    ['https://backup.example/security/agents', 'backup.example', '443', true],
    ['https://backup.example:8443/security/agents', 'backup.example', '8443', true],
    ['https://[fd00::235]:8443/security/agents', 'fd00::235', '8443', true],
    ['https://backup.example/security/agents', 'backup.example', '443', false],
  ])('uses the server proxy decision for %s (server TLS %s)', async (url, host, port, tls) => {
    vi.stubGlobal('location', new URL(url));
    server({ connection: 'proxy', port: '8017', tls });
    renderPage();
    await createToken();
    expect((await screen.findByLabelText('Enrollment command') as HTMLTextAreaElement).value)
      .toBe(`ebs-agent enroll -server ${host} -port ${port} -token ${secret} -out /etc/ebs-agent.token`);
    if (tls) expect(screen.getByText(`On the same network as the server, use its own address and port 8017 with -fingerprint ${fingerprint}.`)).toBeTruthy();
    else expect(screen.getByText('Enable HTTPS on the server to connect directly on the same network.')).toBeTruthy();
  });

  it('keeps the form open when token creation fails', async () => {
    server({ createError: 'Name already exists' });
    renderPage();
    await createToken();
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Name already exists');
    expect(screen.queryByLabelText('Enrollment command')).toBeNull();
  });

  it('does not mint a token when TLS is disabled', async () => {
    const fetch = server({ tls: false });
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Add agent' }));
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Enable HTTPS on this server before adding an agent.');
    expect(screen.queryByRole('button', { name: 'Create token' })).toBeNull();
    expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
  });

  it('does not mint a token when the fingerprint cannot be loaded', async () => {
    server({ fingerprintError: 'Certificate unavailable' });
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Add agent' }));
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Certificate unavailable');
    expect(screen.queryByRole('button', { name: 'Create token' })).toBeNull();
  });

  it('deletes a token and removes its row', async () => {
    server({ tokens: [{ ...unused, name: 'nas backup' }] });
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Delete token nas backup' }));
    await waitFor(() => expect(screen.queryByText('nas backup')).toBeNull());
    expect(screen.getByText('No enrollment tokens yet.')).toBeTruthy();
  });

  it('keeps a token visible when deletion fails', async () => {
    server({ deleteError: 'Could not delete token' });
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Delete token nas' }));
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Could not delete token');
    expect(screen.getByText('nas')).toBeTruthy();
  });

  it('prevents a non-admin from fetching tokens or seeing agent navigation', async () => {
    const fetch = server({ role: 'user' });
    render(<AuthProvider><MemoryRouter initialEntries={['/security/agents']}><Sidebar systemVersion="" systemUptime="" /><Agents /></MemoryRouter></AuthProvider>);
    expect(await screen.findByText('Administrator access required.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Add agent' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Security' })).toBeNull();
    expect(fetch.mock.calls.some(([path]) => path.startsWith('/api/agents/'))).toBe(false);
  });

  it('allows outside dismissal before token creation', async () => {
    server();
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Add agent' }));
    await screen.findByLabelText('Name');
    dismissDialog('outside');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it.each(['Cancel', 'Close', 'Escape', 'outside'])('keeps the one-time token reachable when %s is attempted during creation', async (method) => {
    const pending = deferredResponse();
    const fetch = server();
    const original = fetch.getMockImplementation()!;
    fetch.mockImplementation((path, init) => path === '/api/agents/enroll-tokens' && init?.method === 'POST'
      ? pending.promise : original(path, init));
    renderPage();
    await createToken();
    dismissDialog(method);
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Cancel' }) as HTMLButtonElement).disabled).toBe(true);
    await act(async () => pending.resolve(Response.json({ success: true, data: { token: secret } })));
    expect((await screen.findByLabelText('Enrollment command') as HTMLTextAreaElement).value).toContain(`-token ${secret}`);
    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it.each(['success', 'error'])('ignores a stale certificate %s after cancel and reopen', async (outcome) => {
    const pending = deferredResponse();
    const fetch = server();
    const original = fetch.getMockImplementation()!;
    let first = true;
    fetch.mockImplementation((path, init) => {
      if (path === '/api/config/fingerprint' && first) { first = false; return pending.promise; }
      return original(path, init);
    });
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Add agent' }));
    await screen.findByText('Loading certificate…');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add agent' }));
    await screen.findByLabelText('Name');
    await act(async () => {
      if (outcome === 'success') pending.resolve(Response.json({ success: true, data: { fingerprint: 'b'.repeat(64), enabled: true } }));
      else pending.reject(new Error('Old certificate request failed'));
    });
    expect(screen.queryByRole('alert')).toBeNull();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'laptop' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }));
    expect((await screen.findByLabelText('Enrollment command') as HTMLTextAreaElement).value).toContain(`-fingerprint ${fingerprint}`);
  });

  it('opens only one certificate request while the dialog is already open', async () => {
    const pending = deferredResponse();
    const fetch = server();
    const original = fetch.getMockImplementation()!;
    fetch.mockImplementation((path, init) => path === '/api/config/fingerprint' ? pending.promise : original(path, init));
    renderPage();
    const add = await screen.findByRole('button', { name: 'Add agent' });
    fireEvent.click(add);
    fireEvent.click(add);
    expect(fetch.mock.calls.filter(([path]) => path === '/api/config/fingerprint')).toHaveLength(1);
    await act(async () => pending.resolve(Response.json({ success: true, data: { fingerprint, enabled: true } })));
    expect(await screen.findByLabelText('Name')).toBeTruthy();
  });
});
