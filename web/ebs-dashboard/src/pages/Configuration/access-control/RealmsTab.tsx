import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

export default function RealmsTab() {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Authentication Realms</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left">
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Realm</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Type</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-b border-border/50">
                <td className="py-2 px-3 text-foreground font-mono">ebs</td>
                <td className="py-2 px-3">
                  <Badge variant="secondary" className="text-xs">Local</Badge>
                </td>
                <td className="py-2 px-3 text-xs text-muted-foreground">
                  Local authentication only
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}
