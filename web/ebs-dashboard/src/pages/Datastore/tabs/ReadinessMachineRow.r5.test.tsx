import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import type { MachineReadiness } from '../../../services/api';
import ReadinessMachineRow from './ReadinessMachineRow';

describe('ReadinessMachineRow (Finding #21)', () => {
  it('omits full / Backup tested and shows recovery summary + machine reason for could_not_check', () => {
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
        summary: 'this backup is sealed; only the machine with its sealing password or sealing recovery key can run a recovery check',
      },
      green: false,
      sample_checked: false,
      sealed: true,
      state: 'failed',
      reason: 'office: the last storage check failed',
    };

    render(<ReadinessMachineRow machine={machine} />);

    expect(screen.queryByText(/\bfull\b/i)).toBeNull();
    expect(screen.queryByText(/Backup tested:/i)).toBeNull();
    expect(screen.getByText(/only the machine with its sealing password/i)).toBeTruthy();
    expect(screen.getByText('office: the last storage check failed')).toBeTruthy();
  });

  it('shows machine.reason for a failed machine with damaged manifest and no recovery record', () => {
    const machine: MachineReadiness = {
      backup_type: 'host',
      backup_id: 'broken-box',
      newest_backup: {
        backup_time: '2026-04-14T12:00:00Z',
        time: '2026-04-14T12:00:00Z',
        size_bytes: 0,
      },
      green: false,
      sample_checked: false,
      sealed: false,
      state: 'failed',
      reason: 'broken-box: backup 2026-04-14T12:00:00Z cannot be read (its index.json is damaged)',
    };

    render(<ReadinessMachineRow machine={machine} />);

    expect(
      screen.getByText('broken-box: backup 2026-04-14T12:00:00Z cannot be read (its index.json is damaged)'),
    ).toBeTruthy();
  });

  it('does not show a green Verified badge for an unproven agent pass (state unchecked)', () => {
    const machine: MachineReadiness = {
      backup_type: 'host',
      backup_id: 'laptop',
      newest_backup: {
        backup_time: '2026-04-14T12:00:00Z',
        time: '2026-04-14T12:00:00Z',
        size_bytes: 512000,
      },
      newest_recovery_check: {
        backup_time: '2026-04-14T12:00:00Z',
        received_at: '2026-04-14T14:00:00Z',
        outcome: 'all_came_back',
        reporter: 'laptop',
        sample: false,
        files_checked: 10,
        files_total: 10,
        bytes_checked: 512000,
        duration_ms: 400,
        failed_count: 0,
        left_off_count: 0,
      },
      green: false,
      sample_checked: false,
      sealed: true,
      state: 'unchecked',
      reason: 'laptop: the last test restore ran without the recovery key; run ebs-agent check with the sealing password or -seal-recovery-key',
    };

    render(<ReadinessMachineRow machine={machine} />);

    expect(screen.queryByText('Verified')).toBeNull();
    expect(screen.getByText(/ran without the recovery key/i)).toBeTruthy();
  });
});
