import { useState } from 'react';
import { cn } from '@/lib/utils';
import UserManagementTab from './access-control/UserManagementTab';
import TwoFactorTab from './access-control/TwoFactorTab';
import APITokensTab from './access-control/APITokensTab';
import PermissionsTab from './access-control/PermissionsTab';
import RealmsTab from './access-control/RealmsTab';

const tabs = [
  { id: 'users', label: 'User Management' },
  { id: 'tfa', label: 'Two Factor Auth' },
  { id: 'tokens', label: 'API Tokens' },
  { id: 'permissions', label: 'Permissions' },
  { id: 'realms', label: 'Realms' },
];

export default function AccessControl() {
  const [activeTab, setActiveTab] = useState('users');

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-foreground">Access Control</h2>

      <div className="flex gap-1 border-b border-border">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={cn(
              'px-4 py-2 text-sm transition-colors border-b-2 -mb-px',
              activeTab === tab.id
                ? 'text-primary border-primary'
                : 'text-muted-foreground border-transparent hover:text-foreground hover:border-border'
            )}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'users' && <UserManagementTab />}
      {activeTab === 'tfa' && <TwoFactorTab />}
      {activeTab === 'tokens' && <APITokensTab />}
      {activeTab === 'permissions' && <PermissionsTab />}
      {activeTab === 'realms' && <RealmsTab />}
    </div>
  );
}
