import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { AuthProvider, useAuth } from '../../../contexts/AuthContext';
import { formatDate } from '@/lib/utils';
import type { ReadinessReport } from '../../../services/api';
import ReadinessTab from './ReadinessTab';

const SAMPLE_KEY_HEX = '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc';
const SAMPLE_KEY_TEXT = `Eight.ly Backup Server recovery key
Datastore: production

${SAMPLE_KEY_HEX}

Keep this file somewhere other than the backup server.
`;
const SAMPLE_CHALLENGE_B64 = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=';
const EXPECTED_MAC_B64 = 'i8AaZutOs666lDYA7NHS9wYvW/mOEjPON+BpzwOLiA4=';

function stubServer(
  report: ReadinessReport,
  options: { role?: string; confirmedAt?: string; confirmError?: string } = {},
) {
  const { role = 'admin', confirmedAt = '2026-04-15T15:00:00Z', confirmError } = options;
  const requests: Array<{ url: string; method: string; body: string }> = [];

  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? 'GET').toUpperCase();
    const body = typeof init?.body === 'string' ? init.body : '';
    requests.push({ url, method, body });

    if (url === '/api/auth/status') {
      return Response.json({ success: true, configured: true });
    }
    if (url === '/api/auth/me') {
      return Response.json({ success: true, data: { id: 'u1', username: 'owner', role } });
    }
    if (url.startsWith('/api/readiness/')) {
      return Response.json({ success: true, data: report });
    }
    if (url.endsWith('/recovery-key/challenge') && method === 'POST') {
      return Response.json({
        success: true,
        data: { id: 'chal-123', challenge: SAMPLE_CHALLENGE_B64 },
      });
    }
    if (url.endsWith('/recovery-key/confirm') && method === 'POST') {
      if (confirmError) {
        return Response.json({ success: false, error: confirmError }, { status: 400 });
      }
      return Response.json({
        success: true,
        data: { confirmed: true, confirmed_at: confirmedAt },
      });
    }
    throw new Error(`Unexpected request: ${method} ${url}`);
  });

  vi.stubGlobal('fetch', fetchMock);
  return { fetchMock, requests };
}

function renderReadiness(name = 'production') {
  function Authed() {
    const { status } = useAuth();
    return status === 'authenticated' ? <ReadinessTab name={name} /> : null;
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

describe('ReadinessTab', () => {
  it('renders a green yes answer line, Verified recovery badge, reporter, sample state, and estimate', async () => {
    const report: ReadinessReport = {
      datastore: 'production',
      answer: 'yes',
      line: "Yes: every machine's backups came back in a test this week (1 checked by sample)",
      sample_checked_count: 1,
      machines: [
        {
          backup_type: 'host',
          backup_id: 'laptop',
          newest_backup: {
            backup_time: '2026-04-14T12:00:00Z',
            time: '2026-04-14T12:00:00Z',
            size_bytes: 104857600,
          },
          newest_storage_check: {
            backup_time: '2026-04-14T12:00:00Z',
            received_at: '2026-04-14T13:00:00Z',
            outcome: 'all_came_back',
          },
          newest_recovery_check: {
            backup_time: '2026-04-14T12:00:00Z',
            received_at: '2026-04-14T14:00:00Z',
            outcome: 'all_came_back',
            reporter: 'server',
            sample: true,
            files_checked: 5,
            files_total: 50,
            bytes_checked: 10485760,
            duration_ms: 1000,
            failed_count: 0,
            left_off_count: 0,
          },
          green: true,
          sample_checked: true,
          sealed: false,
          state: 'ready',
          estimated_restore_seconds: 120,
        },
      ],
    };

    stubServer(report);
    renderReadiness('production');

    expect(
      await screen.findByText("Yes: every machine's backups came back in a test this week (1 checked by sample)"),
    ).toBeTruthy();
    expect(screen.getByText('Storage check')).toBeTruthy();
    expect(screen.getByText('Recovery check')).toBeTruthy();
    expect(screen.getByText('Verified')).toBeTruthy();
    expect(screen.getByText('Passed')).toBeTruthy();
    expect(screen.getByText(/reported by/i)).toBeTruthy();
    expect(screen.getByText('sample checked')).toBeTruthy();
    expect(screen.getByText('about 2 minutes to read everything back (from the last test restore)')).toBeTruthy();
  });

  it('renders a no answer line and collapses failed path lists after 10 entries', async () => {
    const failedPaths = Array.from({ length: 12 }, (_, i) => `/data/file-${i + 1}.bin`);
    const report: ReadinessReport = {
      datastore: 'production',
      answer: 'no',
      line: 'laptop: the last test restore failed',
      sample_checked_count: 0,
      machines: [
        {
          backup_type: 'host',
          backup_id: 'laptop',
          newest_backup: {
            backup_time: '2026-04-14T12:00:00Z',
            time: '2026-04-14T12:00:00Z',
            size_bytes: 500000,
          },
          newest_recovery_check: {
            backup_time: '2026-04-14T12:00:00Z',
            received_at: '2026-04-14T14:00:00Z',
            outcome: 'failed',
            reporter: 'server',
            sample: false,
            files_checked: 12,
            files_total: 12,
            bytes_checked: 500000,
            duration_ms: 1000,
            failed_paths: failedPaths,
            failed_count: 12,
            left_off_count: 0,
          },
          green: false,
          sample_checked: false,
          sealed: false,
          state: 'failed',
          reason: 'laptop: the last test restore failed',
        },
      ],
    };

    stubServer(report);
    renderReadiness('production');

    expect(await screen.findByText('laptop: the last test restore failed')).toBeTruthy();
    expect(screen.getByText('/data/file-10.bin')).toBeTruthy();
    expect(screen.queryByText('/data/file-11.bin')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Show 2 more' }));
    expect(screen.getByText('/data/file-11.bin')).toBeTruthy();
    expect(screen.getByText('/data/file-12.bin')).toBeTruthy();
  });

  it('shows the exact sealed storage-only message and command, and never shows "verified"', async () => {
    const storageCheckedAt = '2026-04-14T13:00:00Z';
    const report: ReadinessReport = {
      datastore: 'office-vault',
      answer: 'no',
      line: 'office: storage checked; recovery not yet checked',
      sample_checked_count: 0,
      machines: [
        {
          backup_type: 'host',
          backup_id: 'office',
          newest_backup: {
            backup_time: '2026-04-14T12:00:00Z',
            time: '2026-04-14T12:00:00Z',
            size_bytes: 2048000,
          },
          newest_storage_check: {
            backup_time: '2026-04-14T12:00:00Z',
            received_at: storageCheckedAt,
            outcome: 'all_came_back',
          },
          green: false,
          sample_checked: false,
          sealed: true,
          state: 'storage_only',
          reason: 'office: storage checked; recovery not yet checked',
        },
      ],
    };

    stubServer(report);
    const { container } = renderReadiness('office-vault');

    const expectedSentence = `Storage checked ${formatDate(storageCheckedAt)}. A test restore of a sealed backup runs on the machine that holds its password.`;
    expect(await screen.findByText(expectedSentence)).toBeTruthy();
    expect(screen.queryByText(/ebs-agent check/)).toBeNull();
    expect(container.textContent).not.toMatch(/verified/i);
  });

  it('keeps showing the sealed storage-only message after a server could_not_check recovery record', async () => {
    const storageCheckedAt = '2026-04-14T13:00:00Z';
    const report: ReadinessReport = {
      datastore: 'office-vault',
      answer: 'no',
      line: 'office: storage checked; recovery not yet checked',
      sample_checked_count: 0,
      machines: [
        {
          backup_type: 'host',
          backup_id: 'office',
          newest_backup: {
            backup_time: '2026-04-14T12:00:00Z',
            time: '2026-04-14T12:00:00Z',
            size_bytes: 2048000,
          },
          newest_storage_check: {
            backup_time: '2026-04-14T12:00:00Z',
            received_at: storageCheckedAt,
            outcome: 'all_came_back',
          },
          newest_recovery_check: {
            backup_time: '2026-04-14T12:00:00Z',
            received_at: '2026-04-14T14:00:00Z',
            outcome: 'could_not_check',
            reporter: 'server',
            sample: false,
            files_checked: 0,
            files_total: 0,
            bytes_checked: 0,
            duration_ms: 0,
            failed_count: 0,
            left_off_count: 0,
            summary: 'this backup is sealed; only the machine with its passphrase can run a recovery check',
          },
          green: false,
          sample_checked: false,
          sealed: true,
          state: 'storage_only',
          reason: 'office: storage checked; recovery not yet checked',
        },
      ],
    };

    stubServer(report);
    const { container } = renderReadiness('office-vault');

    const expectedSentence = `Storage checked ${formatDate(storageCheckedAt)}. A test restore of a sealed backup runs on the machine that holds its password.`;
    expect(await screen.findByText(expectedSentence)).toBeTruthy();
    expect(screen.queryByText(/ebs-agent check/)).toBeNull();
    expect(container.textContent).not.toMatch(/verified/i);
  });

  it('confirms the recovery key by sending only {id, mac}, never the pasted key, and clears the field', async () => {
    const report: ReadinessReport = {
      datastore: 'production',
      answer: 'yes',
      line: "Yes: every machine's backups came back in a test this week",
      sample_checked_count: 0,
      machines: [],
    };

    const { requests } = stubServer(report, { confirmedAt: '2026-04-15T15:00:00Z' });
    renderReadiness('production');

    const textarea = (await screen.findByLabelText('Paste your recovery key')) as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: SAMPLE_KEY_TEXT } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm recovery key' }));

    expect(await screen.findByText('Your saved recovery key matches this datastore.')).toBeTruthy();
    expect(screen.getByText(/Recovery key confirmed /)).toBeTruthy();

    await waitFor(() => {
      expect(textarea.value).toBe('');
    });

    const confirmReq = requests.find((r) => r.url.endsWith('/recovery-key/confirm'));
    expect(confirmReq).toBeTruthy();
    const parsedBody = JSON.parse(confirmReq!.body);
    expect(Object.keys(parsedBody).sort()).toEqual(['id', 'mac']);
    expect(parsedBody).toEqual({ id: 'chal-123', mac: EXPECTED_MAC_B64 });

    // Assert the pasted text and raw key hex never appear in any request body or URL.
    for (const req of requests) {
      expect(req.body).not.toContain(SAMPLE_KEY_HEX);
      expect(req.body).not.toContain('Eight.ly Backup Server recovery key');
      expect(req.url).not.toContain(SAMPLE_KEY_HEX);
    }
  });

  it('shows each machine reason in its row when not green despite a passing newest recovery check', async () => {
    const alphaReason = 'alpha: the test restore of backup 2026-04-13T12:00:00Z failed';
    const betaReason = 'beta: the test restore of backup 2026-04-12T12:00:00Z left files off';
    const report: ReadinessReport = {
      datastore: 'production',
      answer: 'no',
      line: alphaReason,
      sample_checked_count: 0,
      machines: [
        {
          backup_type: 'host',
          backup_id: 'alpha',
          newest_backup: {
            backup_time: '2026-04-13T12:00:00Z',
            time: '2026-04-13T12:00:00Z',
            size_bytes: 500000,
          },
          newest_storage_check: {
            backup_time: '2026-04-13T12:00:00Z',
            received_at: '2026-04-13T13:00:00Z',
            outcome: 'all_came_back',
          },
          newest_recovery_check: {
            backup_time: '2026-04-13T12:00:00Z',
            received_at: '2026-04-14T14:00:00Z',
            outcome: 'all_came_back',
            reporter: 'server',
            sample: true,
            files_checked: 2,
            files_total: 10,
            bytes_checked: 100000,
            duration_ms: 500,
            failed_count: 0,
            left_off_count: 0,
          },
          green: false,
          sample_checked: false,
          sealed: false,
          state: 'failed',
          reason: alphaReason,
        },
        {
          backup_type: 'host',
          backup_id: 'beta',
          newest_backup: {
            backup_time: '2026-04-12T12:00:00Z',
            time: '2026-04-12T12:00:00Z',
            size_bytes: 600000,
          },
          newest_storage_check: {
            backup_time: '2026-04-12T12:00:00Z',
            received_at: '2026-04-12T13:00:00Z',
            outcome: 'all_came_back',
          },
          newest_recovery_check: {
            backup_time: '2026-04-12T12:00:00Z',
            received_at: '2026-04-14T15:00:00Z',
            outcome: 'all_came_back',
            reporter: 'server',
            sample: true,
            files_checked: 2,
            files_total: 10,
            bytes_checked: 120000,
            duration_ms: 600,
            failed_count: 0,
            left_off_count: 0,
          },
          green: false,
          sample_checked: false,
          sealed: false,
          state: 'failed',
          reason: betaReason,
        },
      ],
    };

    stubServer(report);
    renderReadiness('production');

    const alphaRow = (await screen.findByText('alpha')).closest('.bg-card') as HTMLElement;
    const betaRow = screen.getByText('beta').closest('.bg-card') as HTMLElement;
    expect(alphaRow).toBeTruthy();
    expect(betaRow).toBeTruthy();

    expect(within(alphaRow).getByText('Verified')).toBeTruthy();
    expect(within(alphaRow).getByText(alphaReason)).toBeTruthy();
    expect(within(alphaRow).queryByText(betaReason)).toBeNull();

    expect(within(betaRow).getByText('Verified')).toBeTruthy();
    expect(within(betaRow).getByText(betaReason)).toBeTruthy();
    expect(within(betaRow).queryByText(alphaReason)).toBeNull();
  });
});
