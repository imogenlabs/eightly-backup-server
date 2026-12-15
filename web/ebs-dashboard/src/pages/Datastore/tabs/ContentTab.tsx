import { useEffect, useState } from 'react';
import { Lock } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { SkeletonTable } from '@/components/ui/skeletons';
import { formatBytes, formatDate } from '@/lib/utils';

interface BackupGroup {
  backup_type: string;
  backup_id: string;
  last_backup?: string;
  size: number;
  count: number;
  owner: string;
  overdue?: boolean;
  sealed?: boolean;
}

export default function ContentTab({ name }: { name: string }) {
  const [content, setContent] = useState<BackupGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    // One request at a time: a refresh is skipped while the last is still
    // running, so responses arrive in order and a slow server still gets
    // through, instead of every reply being overtaken by the next poll.
    let pending = false;
    const load = () => {
      if (pending) return;
      pending = true;
      fetch(`/api/datastores/${name}/content`, { credentials: 'include' })
        .then((r) => r.json())
        .then((d) => { if (!cancelled && d.success) setContent(d.data ?? []); })
        .catch((e) => { if (!cancelled) setError(e.message); })
        .finally(() => { pending = false; if (!cancelled) setLoading(false); });
    };
    load();
    const timer = setInterval(load, 60_000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [name]);

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Backup Content</CardTitle>
      </CardHeader>
      <CardContent>
        {error && <p className="text-sm text-destructive mb-2">{error}</p>}
        {loading ? <SkeletonTable cols={5} /> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left">
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Backup Group</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Last Backup</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Size</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Count</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Owner</th>
              </tr>
            </thead>
            <tbody>
              {content.map((item) => (
                <tr key={`${item.backup_type}/${item.backup_id}`} className="border-b border-border/50 hover:bg-accent/30">
                  <td className="py-2 px-3 text-foreground">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono">{item.backup_type}/{item.backup_id}</span>
                      {item.sealed && (
                        <Badge variant="outline" className="text-[11px] font-normal gap-1">
                          <Lock className="h-3 w-3" />
                          Sealed
                        </Badge>
                      )}
                    </div>
                    {item.sealed && (
                      <p className="mt-1 text-xs text-muted-foreground">
                        Sealed: files are listed by the agent
                      </p>
                    )}
                  </td>
                  <td className="py-2 px-3 text-xs text-muted-foreground">
                    {item.last_backup ? formatDate(item.last_backup) : 'Never'}
                    {item.overdue && (
                      <Badge variant="destructive" className="ml-2 text-xs" title="No new backup for more than 24 hours">Overdue</Badge>
                    )}
                  </td>
                  <td className="py-2 px-3 text-xs text-muted-foreground">{formatBytes(item.size)}</td>
                  <td className="py-2 px-3 text-xs text-muted-foreground">{item.count}</td>
                  <td className="py-2 px-3 text-xs text-muted-foreground">{item.owner}</td>
                </tr>
              ))}
              {content.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                    No backups in this datastore yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        )}
      </CardContent>
    </Card>
  );
}
