// EBS-176 regression tests: the dashboard Datastore Usage card must reflect
// the API, not a hardcoded empty state. Pins three behaviors:
//   1. datastores exist  -> per-store usage renders (no "No datastores" text)
//   2. list is empty     -> the empty state renders
//   3. list fetch fails  -> the error renders, NEVER the empty state
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import DatastoreUsageCard from './DatastoreUsageCard';
import { datastoreApi, type Datastore, type DatastoreStatus } from '../../services/api';

vi.mock('../../services/api', () => ({
  datastoreApi: {
    list: vi.fn(),
    status: vi.fn(),
  },
}));

const mockedList = vi.mocked(datastoreApi.list);
const mockedStatus = vi.mocked(datastoreApi.status);

function store(name: string): Datastore {
  return { name, path: `/var/lib/eightly-backup/${name}`, comment: '', created_at: '2026-05-07T00:00:00Z', removable: false };
}

function status(overrides: Partial<DatastoreStatus> = {}): DatastoreStatus {
  return {
    total: 61285326848,
    used: 5463801856,
    available: 55804747776,
    usage_percent: 8.9,
    backup_count: 12,
    chunk_count: 22,
    chunk_bytes: 4195157,
    chunk_human: '4.00 MB',
    dedup_ratio: 1.0,
    ...overrides,
  };
}

beforeEach(() => {
  vi.resetAllMocks();
});

describe('DatastoreUsageCard', () => {
  it('renders usage for each datastore when datastores exist', async () => {
    mockedList.mockResolvedValue({ success: true, data: [store('teststore'), store('synctest')] });
    mockedStatus.mockResolvedValue({ success: true, data: status() });

    render(<DatastoreUsageCard />);

    await waitFor(() => {
      expect(screen.getByText('teststore')).toBeTruthy();
      expect(screen.getByText('synctest')).toBeTruthy();
    });
    // Usage detail rendered from the status payload, per store.
    expect(screen.getAllByText(/5\.09 GB \/ 57\.08 GB \(8\.9%\)/)).toHaveLength(2);
    expect(screen.queryByText(/No datastores configured/)).toBeNull();
    expect(mockedStatus).toHaveBeenCalledWith('teststore');
    expect(mockedStatus).toHaveBeenCalledWith('synctest');
  });

  it('renders the empty state only when the list is actually empty', async () => {
    mockedList.mockResolvedValue({ success: true, data: [] });

    render(<DatastoreUsageCard />);

    await waitFor(() => {
      expect(screen.getByText('No datastores configured yet.')).toBeTruthy();
    });
    expect(mockedStatus).not.toHaveBeenCalled();
  });

  it('renders an error, not the empty state, when the list fetch fails', async () => {
    mockedList.mockRejectedValue(new Error('401 unauthorized'));

    render(<DatastoreUsageCard />);

    await waitFor(() => {
      expect(screen.getByText(/Failed to load datastores: 401 unauthorized/)).toBeTruthy();
    });
    expect(screen.queryByText(/No datastores configured/)).toBeNull();
  });

  it('degrades a single store to "usage unavailable" when its status fails', async () => {
    mockedList.mockResolvedValue({ success: true, data: [store('teststore'), store('broken')] });
    mockedStatus.mockImplementation((name: string) =>
      name === 'broken'
        ? Promise.reject(new Error('statfs failed'))
        : Promise.resolve({ success: true, data: status() }),
    );

    render(<DatastoreUsageCard />);

    await waitFor(() => {
      expect(screen.getByText('teststore')).toBeTruthy();
      expect(screen.getByText('broken')).toBeTruthy();
    });
    expect(screen.getByText('usage unavailable')).toBeTruthy();
    expect(screen.queryByText(/No datastores configured/)).toBeNull();
  });
});
