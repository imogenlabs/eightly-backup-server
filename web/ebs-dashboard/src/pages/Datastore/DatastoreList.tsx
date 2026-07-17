import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { SkeletonTable } from '@/components/ui/skeletons';
import { formatDate } from '@/lib/utils';
import { AddSquare } from 'iconsax-react';
import { datastoreApi } from '../../services/api';

interface Datastore {
  name: string;
  path: string;
  owner?: string;
  comment: string;
  created_at: string;
  removable: boolean;
}

// EBS-152. The datastore list page. Before this, a
// created datastore was reachable only via the post-create redirect or by
// typing /datastore/<name> — there was no index. Reads datastoreApi.list(),
// which the server already filters by ownership, so each caller sees only the
// datastores they may access.
export default function DatastoreList() {
  const [stores, setStores] = useState<Datastore[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    datastoreApi
      .list()
      .then((d) => setStores(d.data ?? []))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold text-foreground">Datastores</h1>
        <Button asChild>
          <Link to="/datastore/add">
            <AddSquare size={16} variant="Bulk" className="mr-1" />
            Add Datastore
          </Link>
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">All Datastores</CardTitle>
        </CardHeader>
        <CardContent>
          {error && <p className="text-sm text-destructive mb-2">{error}</p>}
          {loading ? (
            <SkeletonTable cols={4} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-border text-left">
                    <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                    <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Path</th>
                    <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                    <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {stores.map((s) => (
                    <tr key={s.name} className="border-b border-border/50 hover:bg-accent/30">
                      <td className="py-2 px-3">
                        <Link
                          to={`/datastore/${encodeURIComponent(s.name)}`}
                          className="font-mono text-primary hover:underline"
                        >
                          {s.name}
                        </Link>
                        {s.removable && (
                          <span className="ml-2 rounded bg-accent px-1.5 py-0.5 text-[10px] text-muted-foreground">
                            removable
                          </span>
                        )}
                      </td>
                      <td className="py-2 px-3 font-mono text-xs text-muted-foreground">{s.path}</td>
                      <td className="py-2 px-3 text-xs text-muted-foreground">{s.comment || '—'}</td>
                      <td className="py-2 px-3 text-xs text-muted-foreground">{formatDate(s.created_at)}</td>
                    </tr>
                  ))}
                  {stores.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                        No datastores yet.{' '}
                        <Link to="/datastore/add" className="text-primary hover:underline">
                          Add one
                        </Link>
                        .
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
