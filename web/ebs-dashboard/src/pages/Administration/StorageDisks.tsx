import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { SkeletonTable } from '@/components/ui/skeletons';
import { HardDrive, FolderOpen, Database, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

interface Disk {
  name: string;
  path: string;
  size: number;
  size_human: string;
  model: string;
  serial: string;
  type: string;
  mountpoint: string;
  filesystem: string;
}

interface DirectoryInfo {
  device: string;
  fstype: string;
  size: string;
  used: string;
  avail: string;
  use_percent: string;
  mountpoint: string;
}

interface ZFSPool {
  name: string;
  size: string;
  allocated: string;
  free: string;
  health: string;
  altroot: string;
}

interface ZFSDataset {
  name: string;
  used: string;
  avail: string;
  refer: string;
  mountpoint: string;
}

const tabs = [
  { id: 'disks', label: 'Disks', icon: HardDrive },
  { id: 'directory', label: 'Directory', icon: FolderOpen },
  { id: 'zfs', label: 'ZFS', icon: Database },
];

export default function StorageDisks() {
  const [activeTab, setActiveTab] = useState('disks');
  const [disks, setDisks] = useState<Disk[]>([]);
  const [dirs, setDirs] = useState<DirectoryInfo[]>([]);
  const [pools, setPools] = useState<ZFSPool[]>([]);
  const [datasets, setDatasets] = useState<ZFSDataset[]>([]);
  const [loadingDisks, setLoadingDisks] = useState(true);
  const [loadingDirs, setLoadingDirs] = useState(true);
  const [loadingZFS, setLoadingZFS] = useState(true);

  const loadDisks = () => {
    setLoadingDisks(true);
    fetch('/api/node/disks', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setDisks(d.data || []); })
      .catch(() => {})
      .finally(() => setLoadingDisks(false));
  };

  const loadDirs = () => {
    setLoadingDirs(true);
    fetch('/api/node/directories', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setDirs(d.data || []); })
      .catch(() => {})
      .finally(() => setLoadingDirs(false));
  };

  const loadZFS = () => {
    setLoadingZFS(true);
    Promise.all([
      fetch('/api/node/zfs/pools', { credentials: 'include' }).then((r) => r.json()),
      fetch('/api/node/zfs/datasets', { credentials: 'include' }).then((r) => r.json()),
    ])
      .then(([p, d]) => {
        if (p.success) setPools(p.data || []);
        if (d.success) setDatasets(d.data || []);
      })
      .catch(() => {})
      .finally(() => setLoadingZFS(false));
  };

  const reload = () => {
    loadDisks();
    loadDirs();
    loadZFS();
  };

  useEffect(() => { reload(); }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Storage / Disks</h2>
        <Button variant="outline" size="sm" onClick={reload} className="gap-2">
          <RefreshCw className="h-4 w-4" />
          Reload
        </Button>
      </div>

      <div className="flex gap-1 border-b border-border">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={cn(
              'px-4 py-2 text-sm transition-colors border-b-2 -mb-px',
              activeTab === tab.id
                ? 'text-primary border-primary'
                : 'text-muted-foreground border-transparent hover:text-foreground hover:border-border'
            )}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'disks' && <DisksTab disks={disks} loading={loadingDisks} />}
      {activeTab === 'directory' && <DirectoryTab dirs={dirs} loading={loadingDirs} />}
      {activeTab === 'zfs' && <ZFSTab pools={pools} datasets={datasets} loading={loadingZFS} />}
    </div>
  );
}

function DisksTab({ disks, loading }: { disks: Disk[]; loading: boolean }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm flex items-center gap-2">
          <HardDrive className="h-4 w-4" />
          Disks
        </CardTitle>
      </CardHeader>
      <CardContent>
        {loading ? (
          <SkeletonTable cols={7} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Device</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Type</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Size</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Model</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Serial</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Filesystem</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Mount Point</th>
                </tr>
              </thead>
              <tbody>
                {disks.map((d) => (
                  <tr key={d.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{d.path}</td>
                    <td className="py-2 px-3">
                      <Badge variant="secondary" className="text-xs">{d.type}</Badge>
                    </td>
                    <td className="py-2 px-3 text-foreground">{d.size_human}</td>
                    <td className="py-2 px-3 text-muted-foreground">{d.model || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground font-mono text-xs">{d.serial || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground">{d.filesystem || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground font-mono">{d.mountpoint || '—'}</td>
                  </tr>
                ))}
                {disks.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-sm text-muted-foreground">
                      No disks found.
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

function DirectoryTab({ dirs, loading }: { dirs: DirectoryInfo[]; loading: boolean }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm flex items-center gap-2">
          <FolderOpen className="h-4 w-4" />
          Directories
        </CardTitle>
      </CardHeader>
      <CardContent>
        {loading ? (
          <SkeletonTable cols={7} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Device</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Type</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Size</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Used</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Available</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Use%</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Mount Point</th>
                </tr>
              </thead>
              <tbody>
                {dirs.map((d) => (
                  <tr key={d.mountpoint} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{d.device}</td>
                    <td className="py-2 px-3">
                      <Badge variant="secondary" className="text-xs">{d.fstype}</Badge>
                    </td>
                    <td className="py-2 px-3 text-foreground">{d.size}</td>
                    <td className="py-2 px-3 text-foreground">{d.used}</td>
                    <td className="py-2 px-3 text-foreground">{d.avail}</td>
                    <td className="py-2 px-3 text-foreground">{d.use_percent}</td>
                    <td className="py-2 px-3 text-muted-foreground font-mono">{d.mountpoint}</td>
                  </tr>
                ))}
                {dirs.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-sm text-muted-foreground">
                      No directories found.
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

function ZFSTab({ pools, datasets, loading }: { pools: ZFSPool[]; datasets: ZFSDataset[]; loading: boolean }) {
  const empty = pools.length === 0 && datasets.length === 0;

  if (loading) {
    return (
      <div className="space-y-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">ZFS Pools</CardTitle>
          </CardHeader>
          <CardContent><SkeletonTable cols={5} rows={3} /></CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">ZFS Datasets</CardTitle>
          </CardHeader>
          <CardContent><SkeletonTable cols={5} rows={3} /></CardContent>
        </Card>
      </div>
    );
  }

  if (empty) {
    return (
      <Card>
        <CardContent className="py-12">
          <div className="text-center">
            <Database className="h-8 w-8 text-muted-foreground mx-auto mb-3" />
            <p className="text-sm text-muted-foreground">ZFS not available on this system.</p>
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Database className="h-4 w-4" />
            ZFS Pools
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Size</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Allocated</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Free</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Health</th>
                </tr>
              </thead>
              <tbody>
                {pools.map((p) => (
                  <tr key={p.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{p.name}</td>
                    <td className="py-2 px-3 text-foreground">{p.size}</td>
                    <td className="py-2 px-3 text-foreground">{p.allocated}</td>
                    <td className="py-2 px-3 text-foreground">{p.free}</td>
                    <td className="py-2 px-3">
                      <Badge
                        variant="secondary"
                        className="text-xs"
                        style={p.health === 'ONLINE' ? { color: 'var(--success)' } : p.health === 'DEGRADED' ? { color: 'var(--warning)' } : {}}
                      >
                        {p.health}
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Database className="h-4 w-4" />
            ZFS Datasets
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Used</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Available</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Refer</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Mountpoint</th>
                </tr>
              </thead>
              <tbody>
                {datasets.map((d) => (
                  <tr key={d.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{d.name}</td>
                    <td className="py-2 px-3 text-foreground">{d.used}</td>
                    <td className="py-2 px-3 text-foreground">{d.avail}</td>
                    <td className="py-2 px-3 text-foreground">{d.refer}</td>
                    <td className="py-2 px-3 text-muted-foreground font-mono">{d.mountpoint}</td>
                  </tr>
                ))}
                {datasets.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                      No ZFS datasets found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
