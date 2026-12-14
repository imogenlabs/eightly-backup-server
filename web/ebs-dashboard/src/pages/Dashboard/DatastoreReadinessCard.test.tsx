import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import DatastoreReadinessCard from './DatastoreReadinessCard';
import { datastoreApi, readinessApi, type Datastore, type ReadinessReport } from '../../services/api';

vi.mock('../../services/api', () => ({
  datastoreApi: {
    list: vi.fn(),
  },
  readinessApi: {
    get: vi.fn(),
  },
}));

const mockedList = vi.mocked(datastoreApi.list);
const mockedReadiness = vi.mocked(readinessApi.get);

function store(name: string): Datastore {
  return { name, path: `/var/lib/eightly-backup/${name}`, comment: '', created_at: '2026-04-01T00:00:00Z', removable: false };
}

beforeEach(() => {
  vi.resetAllMocks();
});

describe('DatastoreReadinessCard', () => {
  it('shows the one-line readiness answer for each datastore and links to its Readiness tab', async () => {
    const yesReport: ReadinessReport = {
      datastore: 'main',
      answer: 'yes',
      line: "Yes: every machine's backups came back in a test this week",
      sample_checked_count: 0,
      machines: [],
    };
    const noReport: ReadinessReport = {
      datastore: 'archive',
      answer: 'no',
      line: 'office: storage checked; recovery not yet checked',
      sample_checked_count: 0,
      machines: [],
    };

    mockedList.mockResolvedValue({ success: true, data: [store('main'), store('archive')] });
    mockedReadiness.mockImplementation((name: string) =>
      Promise.resolve({ success: true, data: name === 'main' ? yesReport : noReport }),
    );

    render(
      <MemoryRouter>
        <DatastoreReadinessCard />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("Yes: every machine's backups came back in a test this week")).toBeTruthy();
      expect(screen.getByText('office: storage checked; recovery not yet checked')).toBeTruthy();
    });

    const links = screen.getAllByRole('link');
    expect(links.map((a) => a.getAttribute('href'))).toEqual([
      '/datastore/main?tab=readiness',
      '/datastore/archive?tab=readiness',
    ]);
  });
});
