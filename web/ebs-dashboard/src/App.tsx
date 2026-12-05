import { lazy, Suspense, useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './contexts/ThemeContext';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { Toaster } from '@/components/ui/sonner';
import { Loader2 } from 'lucide-react';
import MainLayout from './layouts/MainLayout';
import { WelcomePage } from './components/auth/WelcomePage';
import { LoginModal } from './components/auth/LoginPage';
import { SetupPage } from './components/auth/SetupPage';

const Dashboard = lazy(() => import('./pages/Dashboard/Dashboard'));
const Notes = lazy(() => import('./pages/Notes/Notes'));
const Agents = lazy(() => import('./pages/Security/Agents'));
const AccessControl = lazy(() => import('./pages/Configuration/AccessControl'));
const Remotes = lazy(() => import('./pages/Configuration/Remotes'));
const CloudTargets = lazy(() => import('./pages/Configuration/CloudTargets'));
const TrafficControl = lazy(() => import('./pages/Configuration/TrafficControl'));
const Certificates = lazy(() => import('./pages/Configuration/Certificates'));
const Notifications = lazy(() => import('./pages/Configuration/Notifications'));
const Shell = lazy(() => import('./pages/Administration/Shell'));
const StorageDisks = lazy(() => import('./pages/Administration/StorageDisks'));
const DatastoreList = lazy(() => import('./pages/Datastore/DatastoreList'));
const AddDatastore = lazy(() => import('./pages/Datastore/AddDatastore'));
const DatastoreDetail = lazy(() => import('./pages/Datastore/DatastoreDetail'));

function AuthGate({ children }: { children: React.ReactNode }) {
  const { status } = useAuth();
  const [loginOpen, setLoginOpen] = useState(false);

  if (status === 'loading') {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (status === 'unconfigured') {
    return <SetupPage />;
  }

  if (status === 'unauthenticated') {
    return (
      <>
        <WelcomePage onSignIn={() => setLoginOpen(true)} />
        <LoginModal isOpen={loginOpen} onClose={() => setLoginOpen(false)} />
      </>
    );
  }

  return <>{children}</>;
}

export default function App() {
  return (
    <ThemeProvider>
    <AuthProvider>
      <AuthGate>
        <Router>
          <Suspense
            fallback={
              <div className="flex items-center justify-center h-screen">
                <Loader2 className="h-6 w-6 animate-spin text-primary" />
              </div>
            }
          >
            <Routes>
              <Route path="/" element={<MainLayout />}>
                <Route index element={<Navigate to="/dashboard" replace />} />
                <Route path="dashboard" element={<Dashboard />} />
                <Route path="notes" element={<Notes />} />
                <Route path="security/agents" element={<Agents />} />
                <Route path="configuration/access-control" element={<AccessControl />} />
                <Route path="configuration/remotes" element={<Remotes />} />
                <Route path="configuration/cloud-targets" element={<CloudTargets />} />
                <Route path="configuration/traffic-control" element={<TrafficControl />} />
                <Route path="configuration/certificates" element={<Certificates />} />
                <Route path="configuration/notifications" element={<Notifications />} />
                <Route path="administration/shell" element={<Shell />} />
                <Route path="administration/storage-disks" element={<StorageDisks />} />
                <Route path="datastore" element={<DatastoreList />} />
                <Route path="datastore/add" element={<AddDatastore />} />
                <Route path="datastore/:name" element={<DatastoreDetail />} />
              </Route>
            </Routes>
          </Suspense>
        </Router>
      </AuthGate>
      <Toaster />
    </AuthProvider>
    </ThemeProvider>
  );
}
