import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { SkeletonCard } from '@/components/ui/skeletons';
import { ShieldCheck, Upload, RefreshCw } from 'lucide-react';
import { apiFetch } from '../../services/api';

interface CertInfo {
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
  fingerprint: string;
  san: string[];
}

export default function Certificates() {
  const [cert, setCert] = useState<CertInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [showUpload, setShowUpload] = useState(false);
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    fetch('/api/config/certificates', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success && d.data) setCert(d.data); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const handleUpload = async () => {
    setError('');
    try {
      const res = await apiFetch('/api/config/certificates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cert: certPem, key: keyPem }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowUpload(false);
      setCertPem('');
      setKeyPem('');
      load();
    } catch (e: any) { setError(e.message); }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Certificates</h2>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={load} className="gap-2">
            <RefreshCw className="h-4 w-4" />
            Reload
          </Button>
          <Button size="sm" onClick={() => setShowUpload(true)} className="gap-2">
            <Upload className="h-4 w-4" />
            Upload Certificate
          </Button>
        </div>
      </div>

      {loading ? <SkeletonCard lines={4} /> : (
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <ShieldCheck className="h-4 w-4" />
            Current Certificate
          </CardTitle>
        </CardHeader>
        <CardContent>
          {cert ? (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <span className="text-xs text-muted-foreground">Subject</span>
                  <p className="text-sm text-foreground font-mono">{cert.subject}</p>
                </div>
                <div>
                  <span className="text-xs text-muted-foreground">Issuer</span>
                  <p className="text-sm text-foreground font-mono">{cert.issuer}</p>
                </div>
                <div>
                  <span className="text-xs text-muted-foreground">Valid From</span>
                  <p className="text-sm text-foreground">{new Date(cert.not_before).toLocaleString()}</p>
                </div>
                <div>
                  <span className="text-xs text-muted-foreground">Valid Until</span>
                  <p className="text-sm text-foreground">{new Date(cert.not_after).toLocaleString()}</p>
                </div>
              </div>
              {cert.fingerprint && (
                <div>
                  <span className="text-xs text-muted-foreground">Fingerprint</span>
                  <p className="text-xs text-foreground font-mono break-all">{cert.fingerprint}</p>
                </div>
              )}
              {cert.san && cert.san.length > 0 && (
                <div>
                  <span className="text-xs text-muted-foreground">Subject Alternative Names</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {cert.san.map((s) => (
                      <Badge key={s} variant="secondary" className="text-xs">{s}</Badge>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="text-center py-8">
              <ShieldCheck className="h-8 w-8 text-muted-foreground mx-auto mb-3" />
              <p className="text-sm text-muted-foreground">No custom certificate configured.</p>
              <p className="text-xs text-muted-foreground mt-1">Using self-signed certificate.</p>
            </div>
          )}
        </CardContent>
      </Card>
      )}

      <Dialog open={showUpload} onOpenChange={setShowUpload}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader><DialogTitle>Upload Custom Certificate</DialogTitle></DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>Certificate (PEM)</Label>
              <textarea
                className="w-full h-32 p-3 rounded-md bg-background border border-border text-foreground text-xs font-mono resize-y focus:outline-none focus:ring-2 focus:ring-primary"
                value={certPem}
                onChange={(e) => setCertPem(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE-----"
              />
            </div>
            <div className="space-y-2">
              <Label>Private Key (PEM)</Label>
              <textarea
                className="w-full h-32 p-3 rounded-md bg-background border border-border text-foreground text-xs font-mono resize-y focus:outline-none focus:ring-2 focus:ring-primary"
                value={keyPem}
                onChange={(e) => setKeyPem(e.target.value)}
                placeholder="-----BEGIN PRIVATE KEY-----"
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowUpload(false)}>Cancel</Button>
            <Button onClick={handleUpload}>Upload</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
