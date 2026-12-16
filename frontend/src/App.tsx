import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  Building2,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogOut,
  Mail,
  Moon,
  Plus,
  Server,
  ShieldCheck,
  Sparkles,
  Sun,
  Trash2,
  User,
} from 'lucide-react';
import {
  AuthUiConfig,
  ClientRegistrationCreated,
  CsrfInfo,
  RegisteredClient,
  UserIdentity,
  fetchAuthConfig,
  fetchCsrf,
  fetchCurrentUser,
  listClients,
  logoutSession,
  registerClient,
  registerUser,
  requestPasswordReset,
  revokeClient,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Alert } from '@/components/ui/alert';

type RoutePath = '/login' | '/register' | '/forgot-password' | '/workspace' | '/clients';

function normalizePath(pathname: string): RoutePath {
  if (pathname === '/register') return '/register';
  if (pathname === '/forgot-password') return '/forgot-password';
  if (pathname === '/workspace') return '/workspace';
  if (pathname === '/clients') return '/clients';
  return '/login';
}

export default function App() {
  const [route, setRoute] = useState<RoutePath>(() => normalizePath(window.location.pathname));
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem('boot-connect-theme');
    return saved ? saved === 'dark' : true;
  });
  const [config, setConfig] = useState<AuthUiConfig>({
    title: 'Boot Connect',
    subtitle: 'Multi-Tenant OAuth 2.1 & OIDC Identity Server',
    requireTenantCode: true,
    defaultRedirectAfterLogin: '/workspace',
    selfRegistrationEnabled: true,
    registrationEnabled: true,
    registrationMode: 'OPEN',
    profiles: ['m2m-server', 'oidc-web', 'oidc-spa', 'hybrid-service'],
    resourceServers: [],
    issuerUri: window.location.origin,
  });
  const [csrf, setCsrf] = useState<CsrfInfo | null>(null);
  const [user, setUser] = useState<UserIdentity | null>(null);
  const [loadingSession, setLoadingSession] = useState(true);

  useEffect(() => {
    const root = document.documentElement;
    if (dark) {
      root.classList.add('dark');
      localStorage.setItem('boot-connect-theme', 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem('boot-connect-theme', 'light');
    }
  }, [dark]);

  useEffect(() => {
    const onPopState = () => setRoute(normalizePath(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    Promise.all([
      fetchAuthConfig().then(setConfig).catch(() => undefined),
      fetchCsrf().then(setCsrf).catch(() => undefined),
      fetchCurrentUser()
        .then((u) => {
          setUser(u);
          if (u && (window.location.pathname === '/' || window.location.pathname === '/login')) {
            navigate('/workspace');
          }
        })
        .catch(() => undefined)
        .finally(() => setLoadingSession(false)),
    ]);
  }, []);

  function navigate(to: RoutePath, query = '') {
    const url = query ? `${to}${query}` : to;
    window.history.pushState({}, '', url);
    setRoute(to);
  }

  async function handleLogout() {
    await logoutSession();
    setUser(null);
    fetchCsrf().then(setCsrf).catch(() => undefined);
    navigate('/login', '?logout=1');
  }

  return (
    <div className="ambient-bg min-h-screen w-full flex flex-col items-center justify-center px-4 py-10 relative">
      {/* Theme toggle matching screenshot */}
      <div className="fixed top-4 right-4 z-50">
        <Button
          variant="outline"
          size="icon"
          aria-label="Toggle theme"
          onClick={() => setDark((d) => !d)}
          className="bg-[var(--card)]/80 backdrop-blur-sm"
        >
          {dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
        </Button>
      </div>

      {!loadingSession && (route === '/workspace' || route === '/clients') ? (
        <WorkspaceView
          config={config}
          user={user}
          onNavigate={navigate}
          onLogout={handleLogout}
        />
      ) : (
        <div className="w-full max-w-[390px] flex flex-col items-center">
          {/* Brand header matching screenshot */}
          <div className="flex items-center gap-3 mb-5">
            <div className="h-10 w-10 rounded-xl border border-[var(--border)] bg-[var(--card)] flex items-center justify-center shadow-sm">
              <Sparkles className="h-5 w-5 text-[var(--foreground)]" />
            </div>
            <div className="text-left">
              <div className="text-lg font-semibold tracking-tight leading-tight">{config.title}</div>
              <div className="text-xs text-[var(--muted-foreground)]">{config.subtitle}</div>
            </div>
          </div>

          {route === '/login' && (
            <LoginView config={config} csrf={csrf} onRefreshCsrf={() => fetchCsrf().then(setCsrf)} onNavigate={navigate} />
          )}
          {route === '/register' && (
            <RegisterView config={config} onNavigate={navigate} />
          )}
          {route === '/forgot-password' && (
            <ForgotPasswordView config={config} onNavigate={navigate} />
          )}
        </div>
      )}
    </div>
  );
}

function LoginView({
  config,
  csrf,
  onRefreshCsrf,
  onNavigate,
}: {
  config: AuthUiConfig;
  csrf: CsrfInfo | null;
  onRefreshCsrf: () => Promise<void>;
  onNavigate: (to: RoutePath, query?: string) => void;
}) {
  const params = new URLSearchParams(window.location.search);
  const hasError = params.has('error');
  const isLoggedOut = params.has('logout');
  const isRegistered = params.has('registered');

  const [companyCode, setCompanyCode] = useState(params.get('tenant') || '');
  const [username, setUsername] = useState(params.get('user') || '');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    if (!csrf?.token) {
      e.preventDefault();
      await onRefreshCsrf();
      e.currentTarget.submit();
    }
  }

  return (
    <div className="w-full">
      <h1 className="text-center text-xl font-semibold tracking-tight mb-5">Sign In to Your Workspace</h1>

      <Card className="p-6">
        <div className="space-y-3 mb-4">
          {hasError && <Alert variant="error">Invalid company code, username, or password.</Alert>}
          {isLoggedOut && <Alert variant="success">You have been signed out safely.</Alert>}
          {isRegistered && <Alert variant="success">Account created. Sign in with your workspace credentials.</Alert>}
        </div>

        <form method="post" action="/login" onSubmit={handleSubmit} className="space-y-4">
          {csrf && <input type="hidden" name={csrf.parameterName} value={csrf.token} />}

          {config.requireTenantCode && (
            <div className="space-y-1.5">
              <Label htmlFor="companyCode">Company Code</Label>
              <Input
                id="companyCode"
                name="companyCode"
                placeholder="Enter Company Code (or default)"
                value={companyCode}
                onChange={(e) => setCompanyCode(e.target.value)}
                icon={<Building2 className="h-4 w-4" />}
              />
            </div>
          )}

          <div className="space-y-1.5">
            <Label htmlFor="username">Username</Label>
            <Input
              id="username"
              name="username"
              placeholder="Enter username"
              autoComplete="username"
              required
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              icon={<User className="h-4 w-4" />}
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <Label htmlFor="password">Password</Label>
              <button
                type="button"
                onClick={() => onNavigate('/forgot-password')}
                className="text-xs text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition-colors cursor-pointer"
              >
                Forgot password?
              </button>
            </div>
            <div className="relative">
              <Input
                id="password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                placeholder="••••••••"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="pr-9"
                icon={<Lock className="h-4 w-4" />}
              />
              <button
                type="button"
                aria-label="Toggle password visibility"
                onClick={() => setShowPassword((s) => !s)}
                className="absolute right-2.5 top-2.5 text-[var(--muted-foreground)] hover:text-[var(--foreground)] cursor-pointer"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <Button type="submit" className="w-full mt-2 font-semibold">
            Sign In <ArrowRight className="h-4 w-4" />
          </Button>
        </form>

        {config.selfRegistrationEnabled && (
          <div className="mt-5 pt-4 border-t border-[var(--border)] text-center text-xs text-[var(--muted-foreground)]">
            Don&apos;t have a workspace user?{' '}
            <button
              type="button"
              onClick={() => onNavigate('/register')}
              className="text-[var(--foreground)] font-medium hover:underline cursor-pointer"
            >
              Create Account
            </button>
          </div>
        )}
      </Card>
    </div>
  );
}

function RegisterView({
  config,
  onNavigate,
}: {
  config: AuthUiConfig;
  onNavigate: (to: RoutePath, query?: string) => void;
}) {
  const [companyCode, setCompanyCode] = useState('default');
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const created = await registerUser({
        companyCode: companyCode.trim() || 'default',
        fullName,
        username,
        email,
        password,
      });
      onNavigate(
        '/login',
        `?registered=1&tenant=${encodeURIComponent(created.tenantId)}&user=${encodeURIComponent(created.username)}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register account');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="w-full">
      <h1 className="text-center text-xl font-semibold tracking-tight mb-5">Create Workspace Account</h1>

      <Card className="p-6">
        {!config.selfRegistrationEnabled ? (
          <Alert variant="error">Self-registration is disabled by administrator configuration.</Alert>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-3.5">
            {error && <Alert variant="error">{error}</Alert>}

            <div className="space-y-1.5">
              <Label htmlFor="regCompanyCode">Company Code</Label>
              <Input
                id="regCompanyCode"
                placeholder="e.g. acme (or default)"
                value={companyCode}
                onChange={(e) => setCompanyCode(e.target.value)}
                icon={<Building2 className="h-4 w-4" />}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="regFullName">Full Name</Label>
              <Input
                id="regFullName"
                placeholder="Jane Doe"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                icon={<User className="h-4 w-4" />}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="regUsername">Username</Label>
              <Input
                id="regUsername"
                placeholder="jane.doe"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                icon={<User className="h-4 w-4" />}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="regEmail">Email</Label>
              <Input
                id="regEmail"
                type="email"
                placeholder="jane@company.com"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                icon={<Mail className="h-4 w-4" />}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="regPassword">Password</Label>
              <Input
                id="regPassword"
                type="password"
                placeholder="Minimum 6 characters"
                required
                minLength={6}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                icon={<Lock className="h-4 w-4" />}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="regConfirm">Confirm Password</Label>
              <Input
                id="regConfirm"
                type="password"
                placeholder="Repeat password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                icon={<Lock className="h-4 w-4" />}
              />
            </div>

            <Button type="submit" disabled={submitting} className="w-full mt-2 font-semibold">
              {submitting ? 'Creating Account...' : 'Create Account'} <ArrowRight className="h-4 w-4" />
            </Button>
          </form>
        )}

        <div className="mt-5 pt-4 border-t border-[var(--border)] text-center text-xs text-[var(--muted-foreground)]">
          Already registered?{' '}
          <button
            type="button"
            onClick={() => onNavigate('/login')}
            className="text-[var(--foreground)] font-medium hover:underline cursor-pointer"
          >
            Back to Sign In
          </button>
        </div>
      </Card>
    </div>
  );
}

function ForgotPasswordView({
  config,
  onNavigate,
}: {
  config: AuthUiConfig;
  onNavigate: (to: RoutePath) => void;
}) {
  const [companyCode, setCompanyCode] = useState('default');
  const [account, setAccount] = useState('');
  const [statusMessage, setStatusMessage] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setStatusMessage('');
    setSubmitting(true);
    try {
      const res = await requestPasswordReset({ companyCode, account });
      setStatusMessage(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="w-full">
      <h1 className="text-center text-xl font-semibold tracking-tight mb-5">Reset Workspace Password</h1>
      <Card className="p-6">
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && <Alert variant="error">{error}</Alert>}
          {statusMessage && <Alert variant="success">{statusMessage}</Alert>}

          {config.requireTenantCode && (
            <div className="space-y-1.5">
              <Label htmlFor="fpCompanyCode">Company Code</Label>
              <Input
                id="fpCompanyCode"
                value={companyCode}
                onChange={(e) => setCompanyCode(e.target.value)}
                icon={<Building2 className="h-4 w-4" />}
              />
            </div>
          )}

          <div className="space-y-1.5">
            <Label htmlFor="fpAccount">Username or Email</Label>
            <Input
              id="fpAccount"
              placeholder="Enter username or email"
              required
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              icon={<Mail className="h-4 w-4" />}
            />
          </div>

          <Button type="submit" disabled={submitting} className="w-full font-semibold">
            {submitting ? 'Submitting...' : 'Request Recovery'}
          </Button>
        </form>

        <div className="mt-5 pt-4 border-t border-[var(--border)] text-center text-xs text-[var(--muted-foreground)]">
          <button
            type="button"
            onClick={() => onNavigate('/login')}
            className="text-[var(--foreground)] font-medium hover:underline cursor-pointer"
          >
            Back to Sign In
          </button>
        </div>
      </Card>
    </div>
  );
}

function WorkspaceView({
  config,
  user,
  onNavigate,
  onLogout,
}: {
  config: AuthUiConfig;
  user: UserIdentity | null;
  onNavigate: (to: RoutePath) => void;
  onLogout: () => Promise<void>;
}) {
  const [clients, setClients] = useState<RegisteredClient[]>([]);
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [clientName, setClientName] = useState('');
  const [clientId, setClientId] = useState('');
  const [profile, setProfile] = useState(config.profiles[0] || 'm2m-server');
  const [tenantId, setTenantId] = useState(user?.tenantId || 'default');
  const [audiences, setAudiences] = useState(config.resourceServers[0] || '');
  const [scopes, setScopes] = useState('openid profile email');
  const [redirectUris, setRedirectUris] = useState('http://localhost:8080/login/oauth2/code/boot-connect');
  const [createdClient, setCreatedClient] = useState<ClientRegistrationCreated | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!user) {
      onNavigate('/login');
      return;
    }
    setTenantId(user.tenantId || 'default');
    loadClients();
  }, [user]);

  async function loadClients() {
    try {
      const list = await listClients(bootstrapToken || undefined);
      setClients(list);
    } catch {
      // May require INITIAL_ACCESS_TOKEN or ADMIN_JWT when mode != OPEN
    }
  }

  async function handleRegisterClient(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setCreatedClient(null);
    try {
      const res = await registerClient(
        {
          clientId: clientId.trim() || undefined,
          clientName: clientName.trim() || undefined,
          profile,
          tenantId: tenantId.trim() || 'default',
          audiences: audiences
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          scopes: scopes
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          redirectUris:
            profile === 'm2m-server'
              ? []
              : redirectUris
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean),
        },
        bootstrapToken || undefined
      );
      setCreatedClient(res);
      setClientId('');
      setClientName('');
      await loadClients();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Client registration failed');
    }
  }

  async function handleRevoke(id: string) {
    setError('');
    try {
      await revokeClient(id, bootstrapToken || undefined);
      await loadClients();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke client');
    }
  }

  function copySecret(value: string) {
    navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  if (!user) return null;

  return (
    <div className="w-full max-w-4xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl border border-[var(--border)] bg-[var(--card)] flex items-center justify-center">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight">{config.title} Workspace</h1>
            <p className="text-xs text-[var(--muted-foreground)]">
              Signed in as <span className="text-[var(--foreground)] font-medium">{user.username}</span> · Company:{' '}
              <span className="text-[var(--foreground)] font-medium">{user.tenantId}</span>
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <a
            href="/.well-known/openid-configuration"
            target="_blank"
            rel="noreferrer"
            className="text-xs px-3 py-2 rounded-lg border border-[var(--border)] hover:bg-[var(--muted)]"
          >
            OIDC Discovery
          </a>
          <Button variant="outline" size="sm" onClick={onLogout}>
            <LogOut className="h-3.5 w-3.5" /> Sign Out
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Register Client / Server */}
        <Card className="p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-[var(--muted-foreground)]" />
            <h2 className="text-sm font-semibold">Register Server / OIDC Client</h2>
          </div>

          {error && <Alert variant="error">{error}</Alert>}

          {createdClient && (
            <Alert variant="success" className="space-y-2">
              <div className="font-semibold">Registered: {createdClient.clientId}</div>
              {createdClient.clientSecret && (
                <div className="flex items-center justify-between gap-2 rounded bg-black/20 px-2.5 py-1.5 font-mono text-[11px]">
                  <span className="truncate">{createdClient.clientSecret}</span>
                  <button
                    type="button"
                    onClick={() => copySecret(createdClient.clientSecret!)}
                    className="shrink-0 cursor-pointer"
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                </div>
              )}
            </Alert>
          )}

          <form onSubmit={handleRegisterClient} className="space-y-3">
            {config.registrationMode !== 'OPEN' && (
              <div className="space-y-1">
                <Label htmlFor="regToken">Registration Bearer Token ({config.registrationMode})</Label>
                <Input
                  id="regToken"
                  type="password"
                  placeholder="Initial access token or Admin JWT"
                  value={bootstrapToken}
                  onChange={(e) => setBootstrapToken(e.target.value)}
                  icon={<KeyRound className="h-4 w-4" />}
                />
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="cId">Client ID (optional)</Label>
                <Input id="cId" placeholder="auto-generated" value={clientId} onChange={(e) => setClientId(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="cName">Client Name</Label>
                <Input id="cName" placeholder="Order Service" value={clientName} onChange={(e) => setClientName(e.target.value)} />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="cProfile">YAML Profile</Label>
                <select
                  id="cProfile"
                  value={profile}
                  onChange={(e) => {
                    const p = e.target.value;
                    setProfile(p);
                    if (p === 'm2m-server') setScopes('');
                    else setScopes('openid profile email');
                  }}
                  className="flex h-10 w-full rounded-lg border border-[var(--input)] bg-[var(--background)] px-3 text-sm text-[var(--foreground)]"
                >
                  {config.profiles.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="cTenant">Tenant / Company Code</Label>
                <Input id="cTenant" value={tenantId} onChange={(e) => setTenantId(e.target.value)} />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="cAud">Audiences (comma-sep)</Label>
                <Input id="cAud" placeholder="boot-api" value={audiences} onChange={(e) => setAudiences(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="cScopes">Scopes</Label>
                <Input id="cScopes" placeholder="openid profile email" value={scopes} onChange={(e) => setScopes(e.target.value)} />
              </div>
            </div>

            {profile !== 'm2m-server' && (
              <div className="space-y-1">
                <Label htmlFor="cRedirects">Redirect URIs (comma-sep)</Label>
                <Input id="cRedirects" value={redirectUris} onChange={(e) => setRedirectUris(e.target.value)} />
              </div>
            )}

            <Button type="submit" className="w-full">
              <Plus className="h-4 w-4" /> Register in Database
            </Button>
          </form>
        </Card>

        {/* Active Clients in DB */}
        <Card className="p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Registered Clients ({clients.length})</h2>
            <Button variant="ghost" size="sm" onClick={loadClients}>
              Refresh
            </Button>
          </div>

          {clients.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[var(--border)] p-8 text-center text-xs text-[var(--muted-foreground)]">
              No servers or OIDC clients registered in the database yet. Register one using the form or{' '}
              <code>POST /oauth2/register</code>.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
              {clients.map((c) => (
                <div
                  key={c.clientId}
                  className="flex items-start justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--background)]/50 p-3"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="text-sm font-medium truncate">{c.clientName || c.clientId}</div>
                    <div className="text-[11px] font-mono text-[var(--muted-foreground)] truncate">
                      {c.clientId} · {c.profileName} · tenant={c.tenantId}
                    </div>
                    <div className="text-[11px] text-[var(--muted-foreground)]">
                      grants: {c.grantTypes.join(', ')} · scopes: {c.scopes.join(', ')}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Revoke ${c.clientId}`}
                    onClick={() => handleRevoke(c.clientId)}
                  >
                    <Trash2 className="h-4 w-4 text-red-400" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
