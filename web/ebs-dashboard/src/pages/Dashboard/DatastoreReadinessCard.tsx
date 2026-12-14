import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { SkeletonCard } from '@/components/ui/skeletons';
import { CheckCircle2, AlertTriangle, ChevronRight } from 'lucide-react';
import { datastoreApi, readinessApi, type ReadinessReport } from '../../services/api';

interface StoreReadiness {
  name: string;
  report: ReadinessReport | null;
}

export default function DatastoreReadinessCard() {
  const [rows, setRows] = useState<StoreReadiness[] | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const res = await datastoreApi.list();
        const list = res.data ?? [];
        const loaded = await Promise.all(
          list.map(async (s): Promise<StoreReadiness> => {
            try {
              const r = await readinessApi.get(s.name);
              return { name: s.name, report: r.data };
            } catch {
              return { name: s.name, report: null };
            }
          }),
        );
        if (!cancelled) {
          setRows(loaded);
          setError('');
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
        }
      }
    };
    void load();
    const interval = setInterval(() => void load(), 30000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  if (!rows && !error) return <SkeletonCard lines={2} />;

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-sm">Recovery Readiness</CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        {error && !rows ? (
          <p className="text-sm text-destructive">Could not check readiness: {error}</p>
        ) : rows && rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">No datastores configured yet.</p>
        ) : (
          rows?.map((row) => {
            const isYes = row.report?.answer === 'yes';
            const hasFailure = row.report?.machines.some((m) => m.state === 'failed');
            const colorToken = isYes ? 'var(--success)' : hasFailure ? 'var(--destructive)' : 'var(--warning)';
            return (
              <Link
                key={row.name}
                to={`/datastore/${encodeURIComponent(row.name)}?tab=readiness`}
                className="flex items-center justify-between gap-3 rounded-md border border-border/70 bg-secondary/20 px-3 py-2.5 hover:bg-secondary/40 transition-colors"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {row.report ? (
                    isYes ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: colorToken }} />
                    ) : (
                      <AlertTriangle className="h-4 w-4 shrink-0" style={{ color: colorToken }} />
                    )
                  ) : (
                    <AlertTriangle className="h-4 w-4 shrink-0 text-muted-foreground" />
                  )}
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-foreground">{row.name}</div>
                    <div className="text-xs text-muted-foreground truncate">
                      {row.report ? row.report.line : 'Readiness unavailable'}
                    </div>
                  </div>
                </div>
                <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
              </Link>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}
