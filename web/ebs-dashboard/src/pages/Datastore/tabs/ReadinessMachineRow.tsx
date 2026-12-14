import { useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Check, CheckCircle2, AlertTriangle, Copy, Lock, ShieldAlert, Clock } from 'lucide-react';
import { formatBytes, formatDate } from '@/lib/utils';
import type { CheckOutcome, MachineReadiness } from '../../../services/api';

const COLLAPSE_AFTER = 10;

function formatEstimateDuration(seconds: number): string {
  if (seconds < 60) {
    return `${seconds} ${seconds === 1 ? 'second' : 'seconds'}`;
  }
  const totalMinutes = Math.round(seconds / 60);
  if (totalMinutes < 60) {
    return `${totalMinutes} ${totalMinutes === 1 ? 'minute' : 'minutes'}`;
  }
  const hours = Math.floor(totalMinutes / 60);
  const mins = totalMinutes % 60;
  const hourPart = `${hours} ${hours === 1 ? 'hour' : 'hours'}`;
  if (mins === 0) return hourPart;
  return `${hourPart} ${mins} ${mins === 1 ? 'minute' : 'minutes'}`;
}

function storageOutcomeLabel(outcome: CheckOutcome): string {
  switch (outcome) {
    case 'all_came_back':
      return 'Passed';
    case 'failed':
      return 'Failed';
    case 'left_off':
      return 'Incomplete';
    case 'could_not_check':
      return 'Could not check';
  }
}

function recoveryOutcomeLabel(outcome: CheckOutcome): string {
  switch (outcome) {
    case 'all_came_back':
      return 'Verified';
    case 'failed':
      return 'Failed';
    case 'left_off':
      return 'Left files off';
    case 'could_not_check':
      return 'Could not check';
  }
}

function outcomeBadgeStyle(outcome: CheckOutcome): React.CSSProperties {
  if (outcome === 'all_came_back') {
    return {
      color: 'var(--success)',
      borderColor: 'color-mix(in srgb, var(--success) 35%, transparent)',
    };
  }
  if (outcome === 'failed' || outcome === 'left_off') {
    return {
      color: 'var(--destructive)',
      borderColor: 'color-mix(in srgb, var(--destructive) 35%, transparent)',
    };
  }
  return {
    color: 'var(--warning)',
    borderColor: 'color-mix(in srgb, var(--warning) 35%, transparent)',
  };
}

export default function ReadinessMachineRow({
  datastoreName,
  machine,
}: {
  datastoreName: string;
  machine: MachineReadiness;
}) {
  const [showAllFailed, setShowAllFailed] = useState(false);
  const [copied, setCopied] = useState(false);

  const storage = machine.newest_storage_check;
  const recovery = machine.newest_recovery_check;
  const isSealedStorageOnly = machine.sealed && !recovery;
  const agentCommand = `ebs-agent check -datastore ${datastoreName}`;

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(agentCommand);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard unavailable in restricted contexts; command remains selectable.
    }
  };

  const failedPaths = !machine.sealed && recovery?.failed_paths ? recovery.failed_paths : [];
  const visiblePaths = showAllFailed ? failedPaths : failedPaths.slice(0, COLLAPSE_AFTER);
  const hiddenCount = failedPaths.length - visiblePaths.length;

  return (
    <Card className="bg-card border-border">
      <CardContent className="p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {machine.green ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: 'var(--success)' }} />
            ) : machine.state === 'failed' ? (
              <ShieldAlert className="h-4 w-4 shrink-0" style={{ color: 'var(--destructive)' }} />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" style={{ color: 'var(--warning)' }} />
            )}
            <span className="text-sm font-semibold text-foreground">{machine.backup_id}</span>
            <Badge variant="secondary" className="text-[11px] font-normal">
              {machine.backup_type}
            </Badge>
            {machine.sealed && (
              <Badge variant="outline" className="text-[11px] font-normal gap-1">
                <Lock className="h-3 w-3" />
                Sealed
              </Badge>
            )}
          </div>
          <div className="text-xs text-muted-foreground">
            Newest backup: <span className="text-foreground">{formatDate(machine.newest_backup.time)}</span>
            {' · '}
            <span className="text-foreground font-mono">{formatBytes(machine.newest_backup.size_bytes)}</span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {/* Storage check */}
          <div className="rounded-md border border-border/70 bg-secondary/20 p-3 space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-foreground">Storage check</span>
              {storage ? (
                <Badge variant="outline" className="text-[11px]" style={outcomeBadgeStyle(storage.outcome)}>
                  {storageOutcomeLabel(storage.outcome)}
                </Badge>
              ) : (
                <span className="text-muted-foreground">Not checked yet</span>
              )}
            </div>
            {storage && (
              <p className="text-muted-foreground">
                Checked {formatDate(storage.received_at)}
              </p>
            )}
          </div>

          {/* Recovery check */}
          <div className="rounded-md border border-border/70 bg-secondary/20 p-3 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-foreground">Recovery check</span>
              {recovery ? (
                <Badge variant="outline" className="text-[11px]" style={outcomeBadgeStyle(recovery.outcome)}>
                  {recoveryOutcomeLabel(recovery.outcome)}
                </Badge>
              ) : (
                <span className="text-muted-foreground">Not checked yet</span>
              )}
            </div>

            {isSealedStorageOnly ? (
              <div className="space-y-2">
                <p className="text-foreground">
                  {`Storage checked ${storage ? formatDate(storage.received_at) : 'never'}; recovery not yet checked: run a recovery check from an agent that has the key`}
                </p>
                <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-background px-2.5 py-1.5">
                  <code className="font-mono text-xs text-foreground break-all">{agentCommand}</code>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-xs shrink-0 gap-1"
                    onClick={copyCommand}
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? 'Copied' : 'Copy'}
                  </Button>
                </div>
              </div>
            ) : recovery ? (
              <div className="space-y-1 text-muted-foreground">
                <p>
                  Checked {formatDate(recovery.received_at)}
                  {' · '}
                  reported by <span className="text-foreground">{recovery.reporter}</span>
                  {' · '}
                  <span className="text-foreground">{recovery.sample ? 'sample checked' : 'full'}</span>
                </p>
                <p>
                  Backup tested: <span className="text-foreground">{formatDate(recovery.backup_time)}</span>
                </p>
                {failedPaths.length > 0 && (
                  <div className="pt-1 space-y-1">
                    <p className="font-medium" style={{ color: 'var(--destructive)' }}>
                      Failed paths ({failedPaths.length}):
                    </p>
                    <ul className="space-y-0.5 font-mono text-[11px] text-foreground">
                      {visiblePaths.map((p, idx) => (
                        <li key={`${idx}-${p}`} className="break-all">{p}</li>
                      ))}
                    </ul>
                    {failedPaths.length > COLLAPSE_AFTER && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="h-6 px-1.5 text-xs"
                        onClick={() => setShowAllFailed((prev) => !prev)}
                      >
                        {showAllFailed ? 'Show fewer' : `Show ${hiddenCount} more`}
                      </Button>
                    )}
                  </div>
                )}
                {(machine.sealed || failedPaths.length === 0) && recovery.failed_count > 0 && (
                  <p style={{ color: 'var(--destructive)' }}>
                    {recovery.failed_count} {recovery.failed_count === 1 ? 'file' : 'files'} failed
                  </p>
                )}
                {recovery.left_off_count > 0 && (
                  <p style={{ color: 'var(--warning)' }}>
                    {recovery.left_off_count} {recovery.left_off_count === 1 ? 'file' : 'files'} left off
                  </p>
                )}
              </div>
            ) : (
              <p className="text-muted-foreground">
                No test restore has been recorded for this machine yet.
              </p>
            )}
          </div>
        </div>

        {machine.estimated_restore_seconds != null && machine.estimated_restore_seconds > 0 && (
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Clock className="h-3.5 w-3.5 shrink-0" />
            <span>about {formatEstimateDuration(machine.estimated_restore_seconds)} to restore everything (estimate)</span>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
