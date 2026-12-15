import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { formatDate } from '@/lib/utils';
import type { MachineReadiness } from '../../../services/api';
import ReadinessMachineRow from './ReadinessMachineRow';

const SEALED_STORAGE_ONLY_TEXT =
  'A test restore of a sealed backup runs on the machine that holds its password.';

describe('ReadinessMachineRow (sealed agent checks)', () => {
  it('shows the passing agent check details instead of the storage-only notice when a sealed machine is ready', () => {
    const checkedAt = '2026-04-14T15:00:00Z';
    const machine: MachineReadiness = {
      backup_type: 'host',
      backup_id: 'office',
      newest_backup: {
        backup_time: '2026-04-14T12:00:00Z',
        time: '2026-04-14T12:00:00Z',
        size_bytes: 2048000,
      },
      newest_storage_check: {
        backup_time: '2026-04-14T12:00:00Z',
        received_at: '2026-04-14T13:00:00Z',
        outcome: 'all_came_back',
      },
      newest_recovery_check: {
        backup_time: '2026-04-14T12:00:00Z',
        received_at: checkedAt,
        outcome: 'all_came_back',
        reporter: 'office-agent',
        sample: false,
        files_checked: 42,
        files_total: 42,
        bytes_checked: 2048000,
        duration_ms: 1200,
        failed_count: 0,
        left_off_count: 0,
      },
      green: true,
      sample_checked: false,
      sealed: true,
      state: 'ready',
    };

    render(<ReadinessMachineRow machine={machine} />);

    expect(screen.getByText('Verified')).toBeTruthy();
    expect(screen.getByText('office-agent')).toBeTruthy();
    expect(screen.getByText(new RegExp(`Checked ${formatDate(checkedAt).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))).toBeTruthy();
    expect(screen.queryByText(new RegExp(SEALED_STORAGE_ONLY_TEXT))).toBeNull();
  });

  it('shows the failing agent check badge and count instead of the storage-only notice when a sealed machine failed', () => {
    const checkedAt = '2026-04-14T15:00:00Z';
    const machine: MachineReadiness = {
      backup_type: 'host',
      backup_id: 'office',
      newest_backup: {
        backup_time: '2026-04-14T12:00:00Z',
        time: '2026-04-14T12:00:00Z',
        size_bytes: 2048000,
      },
      newest_recovery_check: {
        backup_time: '2026-04-14T12:00:00Z',
        received_at: checkedAt,
        outcome: 'failed',
        reporter: 'office-agent',
        sample: false,
        files_checked: 42,
        files_total: 42,
        bytes_checked: 2048000,
        duration_ms: 900,
        failed_count: 3,
        left_off_count: 0,
      },
      green: false,
      sample_checked: false,
      sealed: true,
      state: 'failed',
      reason: 'office: the last test restore failed',
    };

    render(<ReadinessMachineRow machine={machine} />);

    expect(screen.getByText('Failed')).toBeTruthy();
    expect(screen.getByText('office-agent')).toBeTruthy();
    expect(screen.getByText('3 files failed')).toBeTruthy();
    expect(screen.queryByText(new RegExp(SEALED_STORAGE_ONLY_TEXT))).toBeNull();
  });

  it('does not show the storage-only notice when a sealed machine state is not storage_only', () => {
    const machine: MachineReadiness = {
      backup_type: 'host',
      backup_id: 'office',
      newest_backup: {
        backup_time: '2026-04-14T12:00:00Z',
        time: '2026-04-14T12:00:00Z',
        size_bytes: 2048000,
      },
      newest_storage_check: {
        backup_time: '2026-04-14T12:00:00Z',
        received_at: '2026-04-14T13:00:00Z',
        outcome: 'failed',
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
      },
      green: false,
      sample_checked: false,
      sealed: true,
      state: 'failed',
      reason: 'office: the last storage check failed',
    };

    render(<ReadinessMachineRow machine={machine} />);

    expect(screen.queryByText(new RegExp(SEALED_STORAGE_ONLY_TEXT))).toBeNull();
    expect(screen.getByText('Could not check')).toBeTruthy();
    expect(screen.getByText('server')).toBeTruthy();
  });
});
