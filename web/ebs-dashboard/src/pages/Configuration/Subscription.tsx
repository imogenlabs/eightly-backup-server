import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { CheckCircle } from 'lucide-react';

export default function Subscription() {
  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-foreground">Subscription</h2>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">License Status</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center py-8 space-y-4">
            <div className="h-16 w-16 rounded-full bg-success/10 flex items-center justify-center">
              <CheckCircle className="h-8 w-8 text-success" />
            </div>
            <div className="text-center">
              <h3 className="text-lg font-semibold text-foreground">Eight.ly Backup Server</h3>
              <p className="text-sm text-muted-foreground mt-1">Community Edition</p>
            </div>
            <Badge variant="outline" className="text-xs" style={{ color: 'var(--success)', borderColor: 'color-mix(in srgb, var(--success) 30%, transparent)' }}>
              Active - No Subscription Required
            </Badge>
          </div>

          <div className="border-t border-border pt-4 mt-4">
            <div className="grid grid-cols-2 gap-4 text-sm">
              <div>
                <span className="text-xs text-muted-foreground">Product</span>
                <p className="text-foreground">Eight.ly Backup Server</p>
              </div>
              <div>
                <span className="text-xs text-muted-foreground">Edition</span>
                <p className="text-foreground">Community</p>
              </div>
              <div>
                <span className="text-xs text-muted-foreground">Support</span>
                <p className="text-foreground">Community Forums</p>
              </div>
              <div>
                <span className="text-xs text-muted-foreground">Updates</span>
                <p className="text-foreground">Included</p>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
