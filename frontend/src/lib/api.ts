export interface AuthUiConfig {
  title: string;
  subtitle: string;
  requireTenantCode: boolean;
  defaultRedirectAfterLogin: string;
  selfRegistrationEnabled: boolean;
  registrationEnabled: boolean;
  registrationMode: string;
  profiles: string[];
  resourceServers: string[];
  issuerUri: string;
}

export interface CsrfInfo {
  parameterName: string;
  headerName: string;
  token: string;
}

export interface UserIdentity {
  username: string;
  tenantId: string;
  email: string;
  emailVerified: boolean;
  fullName: string;
  roles: string[];
  enabled: boolean;
}

export interface RegisteredClient {
  clientId: string;
  clientName: string;
  profileName: string;
  tenantId: string;
  audiences: string[];
  scopes: string[];
  roles: string[];
  grantTypes: string[];
  status: string;
  version: number;
}

export interface ClientRegistrationPayload {
  clientId?: string;
  clientName?: string;
  profile?: string;
  tenantId?: string;
  audiences?: string[];
  scopes?: string[];
  roles?: string[];
  grantTypes?: string[];
  authenticationMethods?: string[];
  redirectUris?: string[];
}

export interface ClientRegistrationCreated {
  clientId: string;
  clientName: string;
  clientSecret?: string;
  profile: string;
  tenantId: string;
  audiences: string[];
  scopes: string[];
  grantTypes: string[];
  status: string;
}

export async function fetchCsrf(): Promise<CsrfInfo> {
  const res = await fetch('/csrf', { credentials: 'same-origin' });
  if (!res.ok) throw new Error('Failed to load CSRF token');
  return res.json();
}

export async function fetchAuthConfig(): Promise<AuthUiConfig> {
  const res = await fetch('/api/v1/auth/config', { credentials: 'same-origin' });
  if (!res.ok) throw new Error('Failed to load server configuration');
  return res.json();
}

export async function fetchCurrentUser(): Promise<UserIdentity | null> {
  const res = await fetch('/api/v1/auth/me', { credentials: 'same-origin' });
  if (res.status === 401 || res.status === 403) return null;
  if (!res.ok) throw new Error('Failed to load session');
  return res.json();
}

export async function registerUser(payload: {
  companyCode: string;
  username: string;
  email: string;
  fullName: string;
  password: string;
}): Promise<UserIdentity> {
  const csrf = await fetchCsrf();
  const res = await fetch('/api/v1/auth/register', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      [csrf.headerName]: csrf.token,
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error_description || 'Registration failed');
  }
  return res.json();
}

export async function requestPasswordReset(payload: {
  companyCode: string;
  account: string;
}): Promise<{ accepted: boolean; message: string }> {
  const csrf = await fetchCsrf();
  const res = await fetch('/api/v1/auth/forgot-password', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      [csrf.headerName]: csrf.token,
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error_description || 'Password recovery failed');
  }
  return res.json();
}

export async function logoutSession(): Promise<void> {
  const csrf = await fetchCsrf();
  await fetch('/api/v1/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { [csrf.headerName]: csrf.token },
  });
}

export async function listClients(bootstrapToken?: string): Promise<RegisteredClient[]> {
  const headers: Record<string, string> = {};
  if (bootstrapToken) headers['Authorization'] = `Bearer ${bootstrapToken}`;
  const res = await fetch('/api/v1/clients', { credentials: 'same-origin', headers });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error_description || `Unable to list clients (${res.status})`);
  }
  return res.json();
}

export async function registerClient(
  payload: ClientRegistrationPayload,
  bootstrapToken?: string
): Promise<ClientRegistrationCreated> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (bootstrapToken) headers['Authorization'] = `Bearer ${bootstrapToken}`;
  const res = await fetch('/api/v1/clients/register', {
    method: 'POST',
    credentials: 'same-origin',
    headers,
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error_description || `Client registration failed (${res.status})`);
  }
  return res.json();
}

export async function revokeClient(clientId: string, bootstrapToken?: string): Promise<void> {
  const headers: Record<string, string> = {};
  if (bootstrapToken) headers['Authorization'] = `Bearer ${bootstrapToken}`;
  const res = await fetch(`/api/v1/clients/${encodeURIComponent(clientId)}`, {
    method: 'DELETE',
    credentials: 'same-origin',
    headers,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error_description || `Failed to revoke client (${res.status})`);
  }
}
