import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { formatBytes, formatDate } from '@/lib/utils';
import ContentTab from './ContentTab';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('ContentTab', () => {
  it('shows size, time, and the sealed notice for a sealed backup without affecting unsealed rows', async () => {
    const sealedTime = '2026-12-06T09:00:00Z';
    const plainTime = '2026-12-06T10:30:00Z';
    const sealedSize = 20 * 1024 * 1024;
    const plainSize = 5 * 1024 * 1024;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL | Request) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === '/api/datastores/office/content') {
          return Response.json({
            success: true,
            data: [
              {
                backup_type: 'host',
                backup_id: 'vault',
                last_backup: sealedTime,
                size: sealedSize,
                count: 3,
                owner: 'owner',
                overdue: false,
                sealed: true,
              },
              {
                backup_type: 'host',
                backup_id: 'laptop',
                last_backup: plainTime,
                size: plainSize,
                count: 2,
                owner: 'owner',
                overdue: false,
              },
            ],
          });
        }
        throw new Error(`Unexpected request: ${url}`);
      }),
    );

    render(<ContentTab name="office" />);

    const sealedCell = await screen.findByText('host/vault');
    const sealedRow = sealedCell.closest('tr') as HTMLElement;
    expect(sealedRow).toBeTruthy();
    expect(within(sealedRow).getByText('Sealed')).toBeTruthy();
    expect(within(sealedRow).getByText('Sealed: files are listed by the agent')).toBeTruthy();
    expect(within(sealedRow).getByText(formatBytes(sealedSize))).toBeTruthy();
    expect(within(sealedRow).getByText(formatDate(sealedTime))).toBeTruthy();
    expect(sealedRow.textContent).not.toContain('seal\\pieces.didx');
    expect(sealedRow.textContent).not.toContain('seal.blob');

    const plainCell = screen.getByText('host/laptop');
    const plainRow = plainCell.closest('tr') as HTMLElement;
    expect(plainRow).toBeTruthy();
    expect(within(plainRow).queryByText('Sealed')).toBeNull();
    expect(within(plainRow).queryByText('Sealed: files are listed by the agent')).toBeNull();
    expect(within(plainRow).getByText(formatBytes(plainSize))).toBeTruthy();
    expect(within(plainRow).getByText(formatDate(plainTime))).toBeTruthy();
  });
});
