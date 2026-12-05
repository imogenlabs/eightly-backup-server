import { useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  Speedometer,
  DocumentText,
  Setting2,
  Key,
  Monitor,
  Activity,
  ShieldTick,
  Notification,
  Setting,
  CommandSquare,
  Driver,
  Box1,
  AddSquare,
  Cloud,
} from 'iconsax-react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { ScrollArea } from '@/components/ui/scroll-area';
import { useAuth } from '@/contexts/AuthContext';

const ix = (Icon: any, color: string) => {
  const Wrapped = ({ className }: { className?: string }) => (
    <span className={className}><Icon size={20} color={color} variant="Bulk" /></span>
  );
  Wrapped.displayName = 'IxIcon';
  return Wrapped;
};

interface NavItem {
  to: string;
  label: string;
  icon: ReturnType<typeof ix>;
  children?: NavItem[];
  adminOnly?: boolean;
}

const navTree: NavItem[] = [
  { to: '/dashboard', label: 'Dashboard', icon: ix(Speedometer, '#3b82f6') },
  { to: '/notes', label: 'Notes', icon: ix(DocumentText, '#a78bfa') },
  {
    to: '/security',
    label: 'Security',
    icon: ix(ShieldTick, '#22c55e'),
    adminOnly: true,
    children: [
      { to: '/security/agents', label: 'Agents', icon: ix(Monitor, '#06b6d4') },
    ],
  },
  {
    to: '/configuration',
    label: 'Configuration',
    icon: ix(Setting2, '#64748b'),
    children: [
      { to: '/configuration/access-control', label: 'Access Control', icon: ix(Key, '#f59e0b') },
      { to: '/configuration/remotes', label: 'Remotes', icon: ix(Monitor, '#06b6d4') },
      { to: '/configuration/cloud-targets', label: 'Cloud Targets', icon: ix(Cloud, '#0ea5e9') },
      { to: '/configuration/traffic-control', label: 'Traffic Control', icon: ix(Activity, '#10b981') },
      { to: '/configuration/certificates', label: 'Certificates', icon: ix(ShieldTick, '#22c55e') },
      { to: '/configuration/notifications', label: 'Notifications', icon: ix(Notification, '#f97316') },
    ],
  },
  {
    to: '/administration',
    label: 'Administration',
    icon: ix(Setting, '#8b5cf6'),
    children: [
      { to: '/administration/shell', label: 'Shell', icon: ix(CommandSquare, '#4ade80') },
      { to: '/administration/storage-disks', label: 'Storage / Disks', icon: ix(Driver, '#3b82f6') },
    ],
  },
  {
    to: '/datastore',
    label: 'Datastore',
    icon: ix(Box1, '#ff8c1a'),
    children: [
      { to: '/datastore', label: 'All Datastores', icon: ix(Box1, '#ff8c1a') },
      { to: '/datastore/add', label: 'Add Datastore', icon: ix(AddSquare, '#4ade80') },
    ],
  },
];

interface SidebarProps {
  systemVersion: string;
  systemUptime: string;
}

export default function Sidebar({ systemVersion, systemUptime }: SidebarProps) {
  const { user } = useAuth();
  const [collapsed, setCollapsed] = useState(false);
  const location = useLocation();

  const [expanded, setExpanded] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    navTree.forEach((item) => {
      if (item.children && location.pathname.startsWith(item.to)) {
        init[item.to] = true;
      }
    });
    return init;
  });

  const toggleExpand = (path: string) => {
    setExpanded((prev) => ({ ...prev, [path]: !prev[path] }));
  };

  return (
    <nav
      style={{
        width: collapsed ? 60 : 280,
        transition: 'width 0.3s ease-in-out',
        overflow: 'hidden',
        backgroundColor: 'var(--color-surface, var(--card))',
        borderRight: '1px solid var(--color-border, var(--border))',
        position: 'sticky',
        top: 0,
        height: '100vh',
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      <div
        className="flex items-center justify-between px-4 border-b"
        style={{ borderColor: 'var(--color-border, var(--border))', height: 'var(--header-height, 57px)' }}
      >
        <div className="flex items-center gap-2 min-w-0">
          <img src="/eightly-octopus.webp" alt="Eight.ly" className="h-7 w-7 object-contain shrink-0" />
          {!collapsed && (
            <h4 className="mb-0 font-semibold text-primary truncate" style={{ fontSize: '1.1rem' }}>
              EBS
            </h4>
          )}
        </div>
        <button
          className="h-8 w-8 p-0 text-muted-foreground hover:bg-accent hover:text-foreground transition-colors rounded shrink-0"
          onClick={() => setCollapsed(!collapsed)}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? '→' : '←'}
        </button>
      </div>

      <ScrollArea className="flex-1">
        <div className="p-2">
          {navTree.filter((item) => !item.adminOnly || user?.role === 'admin').map((item) => (
            <TreeItem
              key={item.to}
              item={item}
              collapsed={collapsed}
              expanded={expanded}
              toggleExpand={toggleExpand}
              depth={0}
            />
          ))}
        </div>
      </ScrollArea>

      {!collapsed && (
        <div className="p-4 border-t" style={{ borderColor: 'var(--color-border, var(--border))' }}>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs" style={{ color: 'var(--color-textMuted, var(--muted-foreground))' }}>System Status</span>
              <span
                className="text-xs px-2 py-1 rounded-full"
                style={{
                  backgroundColor: 'color-mix(in srgb, var(--success, #22c55e) 10%, transparent)',
                  color: 'var(--success, #22c55e)',
                  border: '1px solid color-mix(in srgb, var(--success, #22c55e) 20%, transparent)',
                }}
              >
                Healthy
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-xs" style={{ color: 'var(--color-textMuted, var(--muted-foreground))' }}>Version</span>
              <span className="text-xs font-mono" style={{ color: 'var(--color-text, var(--foreground))' }}>
                {systemVersion || '...'}
              </span>
            </div>
            <div className="flex items-start justify-between gap-1">
              <span className="text-xs shrink-0" style={{ color: 'var(--color-textMuted, var(--muted-foreground))' }}>Uptime</span>
              <span
                className="text-xs text-right leading-tight truncate"
                style={{ color: 'var(--primary)' }}
                title={systemUptime}
              >
                {systemUptime || '...'}
              </span>
            </div>
            <div className="pt-2 border-t" style={{ borderColor: 'var(--color-border, var(--border))' }}>
              <div className="text-xs text-center" style={{ color: 'var(--color-textMuted, var(--muted-foreground))' }}>
                &copy; 2026 Eight.ly
              </div>
            </div>
          </div>
        </div>
      )}
    </nav>
  );
}

function TreeItem({
  item,
  collapsed,
  expanded,
  toggleExpand,
  depth,
}: {
  item: NavItem;
  collapsed: boolean;
  expanded: Record<string, boolean>;
  toggleExpand: (path: string) => void;
  depth: number;
}) {
  const hasChildren = item.children && item.children.length > 0;
  const isExpanded = expanded[item.to];
  const Icon = item.icon;

  if (hasChildren) {
    return (
      <div>
        <button
          onClick={() => toggleExpand(item.to)}
          className="flex items-center w-full rounded-lg text-sm transition-all"
          style={{
            backgroundColor: 'transparent',
            color: 'var(--color-textMuted, var(--muted-foreground))',
            padding: collapsed ? '12px' : `12px 16px 12px ${16 + depth * 16}px`,
            justifyContent: collapsed ? 'center' : 'flex-start',
            border: 'none',
            cursor: 'pointer',
            width: '100%',
          }}
          title={collapsed ? item.label : undefined}
        >
          <Icon className="h-5 w-5 shrink-0" />
          {!collapsed && (
            <>
              <span className="ml-3 flex-1 text-left">{item.label}</span>
              {isExpanded ? (
                <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
              )}
            </>
          )}
        </button>
        {!collapsed && isExpanded && (
          <div>
            {item.children!.map((child) => (
              <TreeItem
                key={child.to}
                item={child}
                collapsed={collapsed}
                expanded={expanded}
                toggleExpand={toggleExpand}
                depth={depth + 1}
              />
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <NavLink
      to={item.to}
      end={item.to === '/datastore'}
      style={({ isActive }) => ({
        backgroundColor: 'transparent',
        color: isActive ? 'var(--color-text, var(--foreground))' : 'var(--color-textMuted, var(--muted-foreground))',
        fontWeight: isActive ? 600 : 400,
        borderRadius: 'var(--effect-borderRadius, 0.5rem)',
        padding: collapsed ? '12px' : `12px 16px 12px ${16 + depth * 16}px`,
        transition: 'var(--effect-transition, all 0.2s)',
        textDecoration: 'none',
        display: 'flex',
        justifyContent: collapsed ? 'center' : 'flex-start',
        width: '100%',
      })}
      className="flex items-center rounded-lg text-sm transition-all hover:text-foreground"
      title={collapsed ? item.label : undefined}
    >
      <Icon className="h-5 w-5 shrink-0" />
      {!collapsed && <span className="ml-3">{item.label}</span>}
    </NavLink>
  );
}
