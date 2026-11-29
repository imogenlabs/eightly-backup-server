import { useEffect, useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogFooter } from '@/components/ui/dialog';
import { SkeletonTable } from '@/components/ui/skeletons';
import { Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useAuth } from '../../contexts/AuthContext';
import { apiFetch } from '../../services/api';

interface EnrollmentToken {
  name: string;
  expire: string;
  used: boolean;
  used_by: string;
}

interface ServerCertificate {
  fingerprint: string;
  enabled: boolean;
  connection: 'direct' | 'proxy';
  port: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await apiFetch(path, init);
  const body = await response.json();
  if (!response.ok || !body.success) throw new Error(body.error || 'Request failed. Try again.');
  return body.data;
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'Request failed. Try again.';
}

export default function Agents() {
  const { status, user } = useAuth();
  if (status === 'loading') return <SkeletonTable cols={6} />;
  if (user?.role !== 'admin') return <p className="text-sm text-muted-foreground">Administrator access required.</p>;
  return <AgentEnrollment />;
}

function AgentEnrollment() {
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [showAdd, setShowAdd] = useState(false);
  const [name, setName] = useState('');
  const [certificate, setCertificate] = useState<ServerCertificate | null>(null);
  const [pending, setPending] = useState<'certificate' | 'token' | null>(null);
  const [error, setError] = useState('');
  const [command, setCommand] = useState('');
  const [copied, setCopied] = useState(false);
  const dialog = useRef({ open: false, generation: 0, creating: false });

  const loadTokens = async () => {
    setLoading(true);
    setLoadError('');
    try {
      setTokens(await request<EnrollmentToken[]>('/api/agents/enroll-tokens'));
    } catch (error) {
      setLoadError(errorMessage(error));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let active = true;
    request<EnrollmentToken[]>('/api/agents/enroll-tokens')
      .then((tokens) => { if (active) setTokens(tokens); })
      .catch((error: unknown) => { if (active) setLoadError(errorMessage(error)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  const openAdd = async () => {
    if (dialog.current.open || dialog.current.creating) return;
    dialog.current.open = true;
    const generation = ++dialog.current.generation;
    setName('');
    setCommand('');
    setCopied(false);
    setCertificate(null);
    setError('');
    setShowAdd(true);
    setPending('certificate');
    try {
      const certificate = await request<ServerCertificate>('/api/config/fingerprint');
      if (dialog.current.generation !== generation) return;
      if (certificate.connection !== 'proxy' && !certificate.enabled) throw new Error('Enable HTTPS on this server before adding an agent.');
      if (certificate.connection !== 'proxy' && !/^[a-f0-9]{64}$/.test(certificate.fingerprint)) throw new Error('The server certificate fingerprint is unavailable. Try again.');
      setCertificate(certificate);
    } catch (error) {
      if (dialog.current.generation === generation) setError(errorMessage(error));
    } finally {
      if (dialog.current.generation === generation) setPending(null);
    }
  };

  const closeAdd = (open: boolean) => {
    if (open || dialog.current.creating) return;
    dialog.current.open = false;
    dialog.current.generation++;
    setShowAdd(false);
    setCommand('');
    setCertificate(null);
    setPending(null);
    setError('');
  };

  const createToken = async () => {
    if (!dialog.current.open || dialog.current.creating || !certificate || !name.trim() || pending) return;
    dialog.current.creating = true;
    setError('');
    setPending('token');
    try {
      const created = await request<{ token: string }>('/api/agents/enroll-tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name.trim(), ttl_minutes: 60 }),
      });
      // URL.hostname includes brackets for IPv6; the agent adds its own when dialing.
      const host = window.location.hostname.replace(/^\[|\]$/g, '');
      const port = certificate.connection === 'proxy' ? window.location.port || '443' : certificate.port;
      const pin = certificate.connection === 'proxy' ? '' : ` -fingerprint ${certificate.fingerprint}`;
      setCommand(`ebs-agent enroll -server ${host} -port ${port}${pin} -token ${created.token} -out /etc/ebs-agent.token`);
      void loadTokens();
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      dialog.current.creating = false;
      setPending(null);
    }
  };

  const deleteToken = async (name: string) => {
    if (!window.confirm('Delete this enrollment token?')) return;
    setLoadError('');
    try {
      await request(`/api/agents/enroll-tokens/${encodeURIComponent(name)}`, { method: 'DELETE' });
      await loadTokens();
    } catch (error) {
      setLoadError(errorMessage(error));
    }
  };

  const copyCommand = async () => {
    setError('');
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
    } catch {
      setError('Could not copy. Select the command and copy it.');
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Agents</h2>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadTokens()} className="gap-2">
            <RefreshCw className="h-4 w-4" />Reload
          </Button>
          <Button size="sm" onClick={() => void openAdd()} disabled={showAdd} className="gap-2">
            <Plus className="h-4 w-4" />Add agent
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-sm">Enrollment tokens</CardTitle></CardHeader>
        <CardContent>
          {loadError && <p role="alert" className="text-sm text-destructive mb-3">{loadError}</p>}
          {loading ? <SkeletonTable cols={6} /> : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="border-b border-border text-left">
                  {['Name', 'Token', 'Expires', 'Status', 'Used by', 'Actions'].map((label) => (
                    <th key={label} className="py-2 px-3 text-xs font-medium text-muted-foreground">{label}</th>
                  ))}
                </tr></thead>
                <tbody>
                  {tokens.map((token) => (
                    <tr key={token.name} className="border-b border-border/50 hover:bg-accent/30">
                      <td className="py-2 px-3 text-foreground font-mono">{token.name}</td>
                      <td className="py-2 px-3 text-muted-foreground font-mono">••••••••</td>
                      <td className="py-2 px-3 text-xs text-muted-foreground">{new Date(token.expire).toLocaleString()}</td>
                      <td className="py-2 px-3"><Badge variant="secondary" className="text-xs">{token.used ? 'Used' : 'Unused'}</Badge></td>
                      <td className="py-2 px-3 text-muted-foreground">{token.used_by || '—'}</td>
                      <td className="py-2 px-3">
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-destructive hover:text-destructive" aria-label={`Delete token ${token.name}`} onClick={() => void deleteToken(token.name)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {tokens.length === 0 && !loadError && <tr><td colSpan={6} className="py-8 text-center text-sm text-muted-foreground">No enrollment tokens yet.</td></tr>}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={closeAdd}>
        <DialogContent
          className="sm:max-w-lg"
          onEscapeKeyDown={(event) => { if (pending === 'token') event.preventDefault(); }}
          onPointerDownOutside={(event) => { if (pending === 'token') event.preventDefault(); }}
        >
          <DialogHeader>
            <DialogTitle>{command ? 'Connect your agent' : 'Add agent'}</DialogTitle>
            <DialogDescription>{command ? 'Run this command on the agent. The token is shown only once and expires in one hour.' : 'Create a single-use enrollment token. It expires in one hour.'}</DialogDescription>
          </DialogHeader>
          {command ? (
            <div className="space-y-3">
              <Label htmlFor="enrollment-command">Enrollment command</Label>
              <textarea id="enrollment-command" readOnly value={command} onFocus={(event) => event.currentTarget.select()} className="w-full h-32 p-3 rounded-md bg-background border border-border text-foreground text-xs font-mono resize-y focus:outline-none focus:ring-2 focus:ring-primary" />
              {certificate?.connection === 'proxy' && <p className="text-sm text-muted-foreground">{certificate.enabled
                ? `On the same network as the server, use its own address and port ${certificate.port} with -fingerprint ${certificate.fingerprint}.`
                : 'Enable HTTPS on the server to connect directly on the same network.'}</p>}
            </div>
          ) : certificate ? (
            <div className="space-y-2">
              <Label htmlFor="agent-name">Name</Label>
              <Input id="agent-name" value={name} onChange={(event) => setName(event.target.value)} autoComplete="off" />
            </div>
          ) : pending === 'certificate' ? <p className="text-sm text-muted-foreground">Loading certificate…</p> : null}
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <DialogFooter>
            {command ? <>
              <Button variant="outline" onClick={() => void copyCommand()}>{copied ? 'Copied' : 'Copy command'}</Button>
              <Button onClick={() => closeAdd(false)}>Done</Button>
            </> : <>
              <Button variant="outline" onClick={() => closeAdd(false)} disabled={pending === 'token'}>Cancel</Button>
              {certificate && <Button onClick={() => void createToken()} disabled={!name.trim() || pending !== null}>{pending === 'token' ? 'Creating…' : 'Create token'}</Button>}
            </>}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
