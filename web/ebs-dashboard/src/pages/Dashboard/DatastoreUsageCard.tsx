import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { SkeletonCard } from '@/components/ui/skeletons';
import UsageBar from '@/components/UsageBar';
import { datastoreApi, type DatastoreStatus } from '../../services/api';
import { formatBytes } from '@/lib/utils';

interface StoreUsage {
  name: string;
  status: DatastoreStatus | null;
}

// EBS-176. The dashboard "Datastore Usage" card used to be a hardcoded
// placeholder — it rendered "No datastores configured yet." unconditionally,
// never calling the API. It now reads GET /api/datastores (ownership-filtered
// server-side) plus GET /api/datastores/{name}/status per store, and only
// shows the empty state when the list is actually empty. A list failure shows
// the error, never the empty state; a single store's status failure degrades
// to a row without a bar.
export default function DatastoreUsageCard() {
  const [stores, setStores] = useState<StoreUsage[] | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    const fetchUsage = async () => {
      try {
        const res = await datastoreApi.list();
        const list = res.data ?? [];
        const usage = await Promise.all(
          list.map(async (s): Promise<StoreUsage> => {
            try {
              const st = await datastoreApi.status(s.name);
              return { name: s.name, status: st.data };
            } catch {
              return { name: s.name, status: null };
            }
          }),
        );
        if (!cancelled) {
          setStores(usage);
          setError('');
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      }
    };
    fetchUsage();
    // Per-store status does a statfs + chunk scan server-side; 30s is plenty
    // for a capacity gauge (the 5s node poll stays on the lightweight stats).
    const interval = setInterval(fetchUsage, 30000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  if (!stores && !error) return <SkeletonCard lines={3} />;

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-sm">Datastore Usage</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {error && !stores ? (
          <p className="text-sm text-destructive">Failed to load datastores: {error}</p>
        ) : stores && stores.length === 0 ? (
          <p className="text-sm text-muted-foreground">No datastores configured yet.</p>
        ) : (
          stores?.map((s) =>
            s.status ? (
              <UsageBar
                key={s.name}
                percent={s.status.usage_percent}
                label={s.name}
                detail={`${formatBytes(s.status.used)} / ${formatBytes(s.status.total)} (${s.status.usage_percent.toFixed(1)}%)`}
              />
            ) : (
              <div key={s.name} className="flex justify-between text-xs">
                <span className="text-muted-foreground">{s.name}</span>
                <span className="text-muted-foreground">usage unavailable</span>
              </div>
            ),
          )
        )}
      </CardContent>
    </Card>
  );
}
