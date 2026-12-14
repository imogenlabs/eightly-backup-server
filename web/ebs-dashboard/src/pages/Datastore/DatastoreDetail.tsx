import { useParams, useSearchParams } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import SummaryTab from './tabs/SummaryTab';
import ReadinessTab from './tabs/ReadinessTab';
import ContentTab from './tabs/ContentTab';
import PruneGCTab from './tabs/PruneGCTab';
import SyncJobsTab from './tabs/SyncJobsTab';
import VerifyJobsTab from './tabs/VerifyJobsTab';
import OptionsTab from './tabs/OptionsTab';
import PermissionsTab from './tabs/PermissionsTab';

const tabs = [
  { id: 'summary', label: 'Summary' },
  { id: 'readiness', label: 'Readiness' },
  { id: 'content', label: 'Content' },
  { id: 'prune-gc', label: 'Prune & GC' },
  { id: 'sync-jobs', label: 'Sync Jobs' },
  { id: 'verify-jobs', label: 'Verify Jobs' },
  { id: 'options', label: 'Options' },
  { id: 'permissions', label: 'Permissions' },
];

export default function DatastoreDetail() {
  const { name } = useParams<{ name: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedTab = searchParams.get('tab');
  const activeTab = tabs.some((t) => t.id === requestedTab) ? requestedTab! : 'summary';

  const setActiveTab = (tabId: string) => {
    const next = new URLSearchParams(searchParams);
    if (tabId === 'summary') {
      next.delete('tab');
    } else {
      next.set('tab', tabId);
    }
    setSearchParams(next, { replace: true });
  };

  if (!name) return null;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-foreground">Datastore: {name}</h2>
          <Badge variant="outline" className="text-xs" style={{ color: 'var(--success)', borderColor: 'color-mix(in srgb, var(--success) 30%, transparent)' }}>
            Active
          </Badge>
        </div>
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

      {activeTab === 'summary' && <SummaryTab key={name} name={name} />}
      {activeTab === 'readiness' && <ReadinessTab key={name} name={name} />}
      {activeTab === 'content' && <ContentTab name={name} />}
      {activeTab === 'prune-gc' && <PruneGCTab name={name} />}
      {activeTab === 'sync-jobs' && <SyncJobsTab name={name} />}
      {activeTab === 'verify-jobs' && <VerifyJobsTab name={name} />}
      {activeTab === 'options' && <OptionsTab key={name} name={name} />}
      {activeTab === 'permissions' && <PermissionsTab name={name} />}
    </div>
  );
}
