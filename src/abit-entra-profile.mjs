/**
 * Tenant-scoped Microsoft Entra identity policy. Mutable mail/UPN values are
 * display/filter values; ownership is keyed only by the tenant and object IDs.
 */
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CONSUMER_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';
export function validateEntraConfiguration(value) {
  const allowed = new Set(['tenantId', 'clientId', 'requiredGroupIds', 'upnDomains']);
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.has(key)) ||
      typeof value.tenantId !== 'string' || !GUID.test(value.tenantId) ||
      value.tenantId.toLowerCase() === CONSUMER_TENANT ||
      typeof value.clientId !== 'string' || !GUID.test(value.clientId)) throw new Error('Entra sign-in requires an exact organizational tenant and application client ID.');
  const requiredGroupIds = value.requiredGroupIds ?? [];
  const upnDomains = value.upnDomains ?? ['abitcons.com'];
  if (!Array.isArray(requiredGroupIds) || requiredGroupIds.length > 32 ||
      requiredGroupIds.some(id => typeof id !== 'string' || !GUID.test(id)) ||
      new Set(requiredGroupIds.map(id => id.toLowerCase())).size !== requiredGroupIds.length) throw new Error('Entra required groups must be distinct directory object IDs.');
  if (!Array.isArray(upnDomains) || upnDomains.length < 1 || upnDomains.length > 8 ||
      upnDomains.some(domain => typeof domain !== 'string' || !DOMAIN.test(domain.toLowerCase())) ||
      new Set(upnDomains.map(domain => domain.toLowerCase())).size !== upnDomains.length) throw new Error('Entra work-account domains must be explicit DNS names.');
  return Object.freeze({
    tenantId: value.tenantId.toLowerCase(), clientId: value.clientId.toLowerCase(),
    requiredGroupIds: Object.freeze(requiredGroupIds.map(id => id.toLowerCase()).sort()),
    upnDomains: Object.freeze(upnDomains.map(domain => domain.toLowerCase()).sort())
  });
}
export const entraIssuer = config => 'https://login.microsoftonline.com/' + validateEntraConfiguration(config).tenantId + '/v2.0';
export const entraAuthorizationEndpoint = config => 'https://login.microsoftonline.com/' + validateEntraConfiguration(config).tenantId + '/oauth2/v2.0/authorize';
export function isEntraNativeIdentity(identity, configuration) {
  const config = validateEntraConfiguration(configuration);
  const prefix = 'user/console/~entra:' + config.tenantId + ':';
  if (typeof identity?._id !== 'string' || !identity._id.startsWith(prefix) || !GUID.test(identity._id.slice(prefix.length)) ||
      identity._id !== identity._id.toLowerCase()) return false;
  const upn = identity.email;
  return typeof upn === 'string' && upn.length <= 320 && /^[^\s@#]+@[^\s@#]+\.[^\s@#]+$/.test(upn) &&
    config.upnDomains.includes(upn.slice(upn.lastIndexOf('@') + 1).toLowerCase());
}

/**
 * This function is deliberately self-contained. The exact same implementation
 * is embedded in the pinned native OIDC patch after openid-client has verified
 * the ID-token signature, issuer, audience, expiry, state, nonce and PKCE.
 * No provider token or group membership is copied into a native user record.
 */
export function entraUserFromClaims(claims, profile, config) {
  const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  if (!config || typeof config.tenantId !== 'string' || !guid.test(config.tenantId) ||
      config.tenantId === '9188040d-6c67-4c5b-b112-36a304b66dad' ||
      typeof config.clientId !== 'string' || !guid.test(config.clientId) ||
      !Array.isArray(config.requiredGroupIds) || config.requiredGroupIds.length > 32 ||
      config.requiredGroupIds.some(id => typeof id !== 'string' || !guid.test(id)) ||
      !Array.isArray(config.upnDomains) || config.upnDomains.length === 0) return null;
  if (!claims || claims.iss !== 'https://login.microsoftonline.com/' + config.tenantId + '/v2.0' ||
      claims.tid !== config.tenantId || claims.aud !== config.clientId || claims.ver !== '2.0' ||
      typeof claims.oid !== 'string' || !guid.test(claims.oid) ||
      typeof claims.sub !== 'string' || !/^[A-Za-z0-9_-]{1,255}$/.test(claims.sub) ||
      typeof claims.nonce !== 'string' || !/^[A-Za-z0-9_-]{16,512}$/.test(claims.nonce) ||
      (claims.acct !== 0 && claims.acct !== '0') || claims.idtyp === 'app') return null;
  if (profile && (profile.sub !== claims.sub ||
      (profile.oid !== undefined && profile.oid !== claims.oid) ||
      (profile.tid !== undefined && profile.tid !== claims.tid))) return null;
  if (config.requiredGroupIds.length) {
    if (claims.hasgroups !== undefined || claims._claim_names?.groups !== undefined ||
        claims._claim_sources !== undefined || !Array.isArray(claims.groups) || claims.groups.length > 200 ||
        claims.groups.some(id => typeof id !== 'string' || !guid.test(id)) ||
        !config.requiredGroupIds.every(id => claims.groups.includes(id))) return null;
  }
  const upn = typeof claims.preferred_username === 'string' ? claims.preferred_username : claims.upn;
  if (typeof upn !== 'string' || upn.length > 320 || !/^[^\s@#]+@[^\s@#]+\.[^\s@#]+$/.test(upn) ||
      !config.upnDomains.includes(upn.slice(upn.lastIndexOf('@') + 1).toLowerCase())) return null;
  const name = typeof claims.name === 'string' && !/[\x00-\x1f\x7f]/.test(claims.name) ? claims.name : upn;
  return { strategy: 'oidc', sid: '~entra:' + claims.tid + ':' + claims.oid, name: name.slice(0, 256),
    email: upn, email_verified: false, preset: 'azure' };
}
