import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';

export default function TwoFactorTab() {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Two Factor Authentication</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left">
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">User</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">TFA Type</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Description</th>
                <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Created</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                  No two factor entries configured.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}
