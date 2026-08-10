// Shared usage bar (label + detail + colored fill). Extracted from
// Dashboard.tsx (EBS-176) so the Datastore Usage card can reuse it.
export default function UsageBar({ percent, label, detail }: { percent: number; label: string; detail: string }) {
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-xs">
        <span className="text-muted-foreground">{label}</span>
        <span className="text-foreground">{detail}</span>
      </div>
      <div className="h-2 rounded-full bg-secondary overflow-hidden">
        <div
          className="h-full rounded-full transition-all"
          style={{
            width: `${Math.min(percent, 100)}%`,
            backgroundColor: percent > 90 ? 'var(--destructive)' : percent > 70 ? 'var(--warning)' : 'var(--primary)',
          }}
        />
      </div>
    </div>
  );
}
