import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import OptionsTab from './OptionsTab';

const OPTIONS = {
  name: 'main',
  path: '/mnt/backups/main',
  comment: '',
  removable: false,
  last_seen: null,
  mounted: true,
  cleanup_schedule: 'daily',
  recovery_check: 'weekly',
};

function stubServer() {
  const puts: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/datastores/main/options' && method === 'GET') {
        return Response.json({ success: true, data: OPTIONS });
      }
      if (url === '/api/datastores/main/options' && method === 'PUT') {
        const body = typeof init?.body === 'string' ? init.body : '';
        puts.push(body);
        return Response.json({ success: true, data: { ...OPTIONS, ...JSON.parse(body) } });
      }
      throw new Error(`Unexpected request: ${method} ${url}`);
    }),
  );
  return puts;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('OptionsTab weekly test restore', () => {
  it('shows the current setting and sends only a changed one', async () => {
    const puts = stubServer();
    render(<OptionsTab name="main" />);

    const select = (await screen.findByLabelText('Test restore')) as HTMLSelectElement;
    expect(select.value).toBe('weekly');

    fireEvent.change(select, { target: { value: 'off' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(puts).toHaveLength(1));
    expect(JSON.parse(puts[0])).toEqual({ recovery_check: 'off' });
  });

  it('does not send the setting when it was not changed here', async () => {
    const puts = stubServer();
    render(<OptionsTab name="main" />);

    await screen.findByLabelText('Test restore');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(puts).toHaveLength(1));
    expect(JSON.parse(puts[0])).not.toHaveProperty('recovery_check');
  });
});
