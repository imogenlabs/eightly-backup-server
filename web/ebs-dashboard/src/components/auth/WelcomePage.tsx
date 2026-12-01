import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import {
  ArrowRight, BookOpen, MessageCircle, GitBranch,
  Layers, Zap, Terminal, RotateCcw,
} from 'lucide-react';

interface WelcomePageProps {
  onSignIn: () => void;
}

export function WelcomePage({ onSignIn }: WelcomePageProps) {
  return (
    <div className="min-h-screen bg-background">
      <header className="flex items-center justify-between px-6 py-4 border-b border-border">
        <div className="flex items-center gap-3">
          <img src="/eightly-octopus.webp" alt="Eight.ly" className="h-9 w-9 object-contain" />
          <span className="text-lg font-bold">
            Eight<span className="text-primary">.ly</span>{' '}
            <span className="text-muted-foreground font-normal">Backup Server</span>
          </span>
        </div>
        <Button onClick={onSignIn} className="bg-primary hover:bg-primary/90 text-primary-foreground">
          Sign in
        </Button>
      </header>

      <section className="max-w-4xl mx-auto px-6 pt-20 pb-12 text-center">
        <div className="h-24 w-24 mx-auto mb-6">
          <img src="/eightly-octopus-v3b.png" alt="Eight.ly" className="h-24 w-24 object-contain" />
        </div>
        <h1 className="text-4xl sm:text-5xl font-extrabold tracking-tight mb-4">
          Enterprise backup for your<br />Eight.ly infrastructure.
        </h1>
        <p className="text-lg text-muted-foreground max-w-2xl mx-auto mb-8">
          Eight.ly Backup Server provides deduplicating, incremental backups for VMs,
          containers, Docker volumes, and NAS configurations. Fast backups. Instant restores.
          Sleep well.
        </p>
        <Button
          size="lg"
          onClick={onSignIn}
          className="bg-primary hover:bg-primary/90 text-primary-foreground text-base px-8 py-3"
        >
          Sign in to get started
          <ArrowRight className="w-4 h-4 ml-2" />
        </Button>
      </section>

      <section className="max-w-5xl mx-auto px-6 pb-16">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <FeatureCard
            icon={Layers}
            title="Deduplication"
            description="Content-addressable storage with chunk-level deduplication. Store months of backups in a fraction of the space."
          />
          <FeatureCard
            icon={Zap}
            title="Incremental Backup"
            description="Only changed blocks are transferred. Fast, bandwidth-efficient backups that don't slow down your infrastructure."
          />
          <FeatureCard
            icon={Terminal}
            title="Web Terminal"
            description="Built-in shell access for server management. No SSH client needed -- administer directly from your browser."
          />
          <FeatureCard
            icon={RotateCcw}
            title="Instant Restore"
            description="Granular, file-level restore or full VM recovery. Get back to a known-good state in minutes, not hours."
          />
        </div>
      </section>

      <section className="max-w-3xl mx-auto px-6 pb-16">
        <h2 className="text-2xl font-bold text-center mb-8">How it works</h2>
        <div className="space-y-6">
          <Step number={1} title="Sign in" description="First-time setup creates your admin account. After that, sign in with your credentials." />
          <Step number={2} title="Add a Datastore" description="Point EBS at a disk or directory. It becomes a deduplicated backup target for your infrastructure." />
          <Step number={3} title="Schedule Backups" description="Configure backup jobs from Eight.ly OS or manually. EBS handles deduplication, verification, and pruning." />
          <Step number={4} title="Sleep Well" description="Automated verification, garbage collection, and sync jobs keep your backups healthy. Restore any time." />
        </div>
      </section>

      <section className="max-w-3xl mx-auto px-6 pb-20">
        <h2 className="text-2xl font-bold text-center mb-6">Need help?</h2>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <HelpLink
            icon={BookOpen}
            title="Documentation"
            description="Setup guides, datastore configuration, backup scheduling."
            href="https://wiki.eight.ly"
          />
          <HelpLink
            icon={MessageCircle}
            title="Discord"
            description="Join the community for support and discussion."
            href="https://discord.gg/Y9jbyrnTTj"
          />
          <HelpLink
            icon={GitBranch}
            title="GitHub"
            description="Source code, issues, feature requests."
            href="https://github.com/imogenlabs/eightly-backup-server"
          />
        </div>
      </section>

      <footer className="border-t border-border py-6 px-6">
        <div className="flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-muted-foreground max-w-5xl mx-auto">
          <span>Built by Imogen Labs</span>
          <span>&copy; 2026 Eight.ly Backup Server</span>
        </div>
      </footer>
    </div>
  );
}

function FeatureCard({
  icon: Icon,
  title,
  description,
}: {
  icon: any;
  title: string;
  description: string;
}) {
  return (
    <Card className="shadow-sm hover:shadow-md transition-shadow">
      <CardContent className="p-5">
        <div className="w-10 h-10 rounded-xl bg-primary/15 flex items-center justify-center mb-3">
          <Icon className="w-5 h-5 text-primary" />
        </div>
        <h3 className="font-semibold text-sm mb-1">{title}</h3>
        <p className="text-xs text-muted-foreground leading-relaxed">{description}</p>
      </CardContent>
    </Card>
  );
}

function Step({
  number,
  title,
  description,
}: {
  number: number;
  title: string;
  description: string;
}) {
  return (
    <div className="flex items-start gap-4">
      <div className="w-8 h-8 rounded-full bg-primary text-primary-foreground flex items-center justify-center text-sm font-bold shrink-0">
        {number}
      </div>
      <div>
        <h3 className="font-semibold">{title}</h3>
        <p className="text-sm text-muted-foreground">{description}</p>
      </div>
    </div>
  );
}

function HelpLink({
  icon: Icon,
  title,
  description,
  href,
}: {
  icon: any;
  title: string;
  description: string;
  href: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="block p-4 rounded-xl border border-border bg-card hover:border-primary/40 hover:shadow-md transition-all"
    >
      <Icon className="w-5 h-5 text-primary mb-2" />
      <h3 className="font-semibold text-sm mb-0.5">{title}</h3>
      <p className="text-xs text-muted-foreground">{description}</p>
    </a>
  );
}
