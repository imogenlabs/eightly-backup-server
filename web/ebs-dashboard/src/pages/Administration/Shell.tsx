import { useEffect, useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Terminal as TerminalIcon, RefreshCw } from 'lucide-react';

export default function Shell() {
  const termRef = useRef<HTMLDivElement>(null);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState('');
  const xtermRef = useRef<any>(null);
  const wsRef = useRef<WebSocket | null>(null);
  // EBS-153: hold the ResizeObserver so it can actually be disconnected.
  // connect() is async, so the cleanup closure it returned was a Promise that
  // React never invoked — every Reconnect leaked another observer.
  const roRef = useRef<ResizeObserver | null>(null);

  // Read a theme token as a concrete colour. xterm renders to a canvas and
  // cannot use `var(--x)`, so the values are resolved from the CSS variables
  // the theme sets (EBS-153, replacing the hardcoded #0f0f0f/#ff8c1a).
  const token = (name: string, fallback: string) => {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  };

  const connect = async () => {
    setError('');
    if (!termRef.current) return;

    const { Terminal } = await import('@xterm/xterm');
    const { FitAddon } = await import('@xterm/addon-fit');
    await import('@xterm/xterm/css/xterm.css');

    if (xtermRef.current) {
      xtermRef.current.dispose();
    }
    // Disconnect any observer from a prior connect before making a new one.
    roRef.current?.disconnect();

    const bg = token('--card', '#0f0f0f');
    const term = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: bg,
        foreground: token('--card-foreground', '#e0e0e0'),
        cursor: token('--primary', '#ff8c1a'),
        selectionBackground: token('--primary', '#ff8c1a') + '44',
      },
    });

    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);

    term.open(termRef.current);
    fitAddon.fit();
    xtermRef.current = term;

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/api/shell/ws`);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
      const size = { cols: term.cols, rows: term.rows };
      ws.send(JSON.stringify({ type: 'resize', ...size }));
    };

    ws.onmessage = (evt) => {
      term.write(evt.data);
    };

    ws.onclose = () => {
      setConnected(false);
      term.write('\r\n\x1b[31m[Connection closed]\x1b[0m\r\n');
    };

    ws.onerror = () => {
      setError('WebSocket connection failed. Shell requires a WebSocket endpoint.');
      setConnected(false);
    };

    term.onData((data: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(data);
      }
    });

    term.onResize(({ cols, rows }: { cols: number; rows: number }) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    });

    const resizeObserver = new ResizeObserver(() => fitAddon.fit());
    resizeObserver.observe(termRef.current);
    roRef.current = resizeObserver;
  };

  useEffect(() => {
    connect();
    return () => {
      roRef.current?.disconnect();
      if (wsRef.current) wsRef.current.close();
      if (xtermRef.current) xtermRef.current.dispose();
    };
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Shell</h2>
        <Button variant="outline" size="sm" onClick={connect} className="gap-2">
          <RefreshCw className="h-4 w-4" />
          Reconnect
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <TerminalIcon className="h-4 w-4" />
            Terminal
            {connected && (
              <span className="ml-2 text-xs text-success">Connected</span>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {error && (
            <div className="p-4 text-sm text-destructive">{error}</div>
          )}
          <div
            ref={termRef}
            className="w-full bg-card"
            style={{ height: 'calc(100vh - 220px)', minHeight: '400px' }}
          />
        </CardContent>
      </Card>
    </div>
  );
}
