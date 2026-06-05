import { useState } from 'react';
import { LogOut, User, UserCircle, Moon, Sun } from 'lucide-react';
import { useAuth } from '@/contexts/AuthContext';
import { useTheme } from '@/contexts/ThemeContext';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';

interface HeaderProps {
  systemVersion: string;
  systemUptime: string;
}

export default function Header({ systemVersion, systemUptime }: HeaderProps) {
  const { user, logout } = useAuth();
  const { themeConfig, setTheme } = useTheme();
  const isLight = themeConfig?.category === 'light';
  const [showUserDropdown, setShowUserDropdown] = useState(false);

  const handleLogout = async () => {
    if (window.confirm('Log out of Eight.ly Backup Server?')) {
      await logout();
    }
    setShowUserDropdown(false);
  };

  return (
    <header
      className="flex items-center justify-between px-4 shrink-0"
      style={{
        height: 'var(--header-height, 57px)',
        backgroundColor: 'var(--color-surface, var(--card))',
        borderBottom: '1px solid var(--color-border, var(--border))',
      }}
    >
      <div className="flex items-center gap-2">
        <img src="/eightly-octopus.webp" alt="" className="h-9 w-9 object-contain" />
        <h5 className="mb-0 text-sm font-medium" style={{ color: 'var(--color-text, var(--foreground))' }}>
          Eight.ly Backup Server
        </h5>
        {systemVersion && (
          <span className="text-xs font-mono text-muted-foreground border border-border rounded px-2 py-1">
            {systemVersion}
          </span>
        )}
      </div>

      <div className="flex items-center gap-3">
        <Badge variant="outline" className="bg-green-500/10 text-green-500 border-green-500">
          System: Healthy
        </Badge>
        {systemUptime && (
          <Badge variant="outline" className="text-muted-foreground">
            Uptime: {systemUptime}
          </Badge>
        )}

        <Button
          variant="ghost"
          size="sm"
          className="h-8 w-8 p-0 text-muted-foreground hover:bg-accent hover:text-foreground transition-colors"
          onClick={() => setTheme(isLight ? 'obsidian' : 'eightly-light')}
          aria-label={isLight ? 'Switch to dark mode' : 'Switch to light mode'}
          title={isLight ? 'Switch to dark mode' : 'Switch to light mode'}
        >
          {isLight ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
        </Button>

        {user && (
          <DropdownMenu open={showUserDropdown} onOpenChange={setShowUserDropdown}>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="sm"
                className="h-8 w-8 p-0 text-muted-foreground hover:bg-accent hover:text-foreground transition-colors"
              >
                <UserCircle className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              align="end"
              className="w-48"
              style={{
                backgroundColor: 'var(--color-surface, var(--card))',
                border: '1px solid var(--color-border, var(--border))',
              }}
            >
              <div className="p-3 border-b" style={{ borderColor: 'var(--color-border, var(--border))' }}>
                <div className="font-bold" style={{ color: 'var(--color-text, var(--foreground))' }}>
                  {user.username}
                </div>
                <small className="text-muted-foreground">
                  <Badge variant="outline" className="text-xs mt-1">
                    {user.role}
                  </Badge>
                </small>
              </div>
              <DropdownMenuItem
                style={{ color: 'var(--color-text, var(--foreground))', padding: '0.5rem 1rem' }}
              >
                <User className="h-4 w-4 mr-2" />
                Profile
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                className="text-red-500"
                style={{ padding: '0.5rem 1rem' }}
                onClick={handleLogout}
              >
                <LogOut className="h-4 w-4 mr-2" />
                Logout
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>
    </header>
  );
}
