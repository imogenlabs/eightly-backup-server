import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import RecoveryCard from './RecoveryCard';

const apiFetchMock = vi.fn();

vi.mock('../../../services/api', () => ({
  apiFetch: (...args: unknown[]) => apiFetchMock(...args),
}));

vi.mock('../../../contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u-1', username: 'admin', role: 'admin' } }),
}));

const HEX64 = '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc';

describe('RecoveryCard client-side recovery key validation (Finding #1)', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  it('refuses a sealing recovery key locally without calling apiFetch and clears the input', async () => {
    const onImported = vi.fn();
    render(
      <RecoveryCard
        name="vault"
        cloudTargets={[{ name: 's3-main' }]}
        onImported={onImported}
      />,
    );

    const sealingKey = `Eight.ly Backup sealing recovery key\n\n${HEX64}\n`;
    const textarea = screen.getByPlaceholderText('Or paste the recovery key') as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: sealingKey } });
    fireEvent.click(screen.getByRole('button', { name: /Restore from cloud/i }));

    await waitFor(() => {
      expect(
        screen.getByText('This is a sealing recovery key, not a datastore recovery key.'),
      ).toBeTruthy();
    });
    expect(apiFetchMock).not.toHaveBeenCalled();
    expect(onImported).not.toHaveBeenCalled();
    expect(textarea.value).toBe('');
  });

  it('refuses an invalid key locally without calling apiFetch', async () => {
    render(
      <RecoveryCard
        name="vault"
        cloudTargets={[{ name: 's3-main' }]}
      />,
    );

    const textarea = screen.getByPlaceholderText('Or paste the recovery key') as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: 'not-a-valid-key' } });
    fireEvent.click(screen.getByRole('button', { name: /Restore from cloud/i }));

    await waitFor(() => {
      expect(screen.getByText(/No recovery key found/i)).toBeTruthy();
    });
    expect(apiFetchMock).not.toHaveBeenCalled();
    expect(textarea.value).toBe('');
  });
});
