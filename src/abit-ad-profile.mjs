/**
 * Pure boundary checks for the reviewed online Windows AD adapter.
 * Directory identity is a pinned domain SID plus RID, never a mutable mail value.
 */
import { validateAdConfiguration } from './abit-ad-auth.mjs';

export { validateAdConfiguration };
export function adConfigurationFromNative(value) {
  const fields = ['realm','upn_suffix','dc_hostname','search_base','domain_sid','netbios_domain','required_group_sids'];
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== fields.length || fields.some(key => !Object.hasOwn(value, key))) throw new Error('Invalid AD native policy.');
  return validateAdConfiguration({
    realm:value.realm, upnSuffix:value.upn_suffix, dcHostname:value.dc_hostname,
    searchBase:value.search_base, domainSid:value.domain_sid, netbiosDomain:value.netbios_domain,
    requiredGroupSids:value.required_group_sids
  });
}
export function adNativeConfiguration(value) {
  const c = validateAdConfiguration(value);
  return Object.freeze({
    realm:c.realm, upn_suffix:c.upnSuffix, dc_hostname:c.dcHostname, search_base:c.searchBase,
    domain_sid:c.domainSid, netbios_domain:c.netbiosDomain, required_group_sids:[...c.requiredGroupSids]
  });
}
export function isAdUpn(value, config) {
  if (typeof value !== 'string' || value.length > 256 || /[\s\\/\0-\x1f\x7f]/.test(value)) return false;
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]{0,63})@([A-Za-z0-9.-]+)$/.exec(value);
  return !!match && match[2].toLowerCase() === config.upnSuffix.toLowerCase();
}
export function isAdNativeIdentity(identity, config) {
  if (!identity || typeof identity._id !== 'string' || typeof config?.domainSid !== 'string') return false;
  const prefix = 'user/console/~ad:' + config.domainSid + '-';
  const rid = identity._id.startsWith(prefix) ? identity._id.slice(prefix.length) : '';
  return /^[1-9][0-9]{0,9}$/.test(rid) && Number(rid) <= 4294967295 && isAdUpn(identity.email, config);
}
/**
 * Self-contained by design: this exact function is embedded in the pinned native
 * patch and exercised by tests. The credential adapter independently verifies
 * Kerberos, SASL confidentiality, authenticated identity, policy and AD status.
 */
export function adUserFromResult(result, configuration) {
  if (!result || typeof result !== 'object' || Array.isArray(result) || !configuration ||
      result.accountEnabled !== true || result.accountLocked !== false ||
      result.accountExpired !== false || result.passwordExpired !== false) return null;
  const domainSid = configuration.domainSid;
  if (typeof domainSid !== 'string' || !/^S-1-5-21-(?:[0-9]+-){2}[0-9]+$/.test(domainSid)) return null;
  const sid = result.sid, rid = typeof sid === 'string' && sid.startsWith(domainSid + '-') ? sid.slice(domainSid.length + 1) : '';
  if (!/^[1-9][0-9]{0,9}$/.test(rid) || Number(rid) > 4294967295) return null;
  const upn = result.userPrincipalName, sam = result.samAccountName;
  if (typeof upn !== 'string' || upn.length > 256 || typeof configuration.upnSuffix !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z0-9.-]+$/.test(upn) ||
      upn.slice(upn.indexOf('@') + 1).toLowerCase() !== configuration.upnSuffix.toLowerCase() ||
      typeof sam !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(sam)) return null;
  if (!Array.isArray(result.groupSids) || result.groupSids.length > 2048 ||
      !result.groupSids.every(group => typeof group === 'string' && /^S-1-[0-9]+(?:-[0-9]+){1,15}$/.test(group)) ||
      !Array.isArray(configuration.requiredGroupSids) || configuration.requiredGroupSids.length < 1 ||
      !configuration.requiredGroupSids.every(group => result.groupSids.includes(group))) return null;
  const displayName = typeof result.displayName === 'string' && result.displayName.length > 0 &&
      result.displayName.length <= 256 && !/[\0-\x1f\x7f]/.test(result.displayName) ? result.displayName : sam;
  return Object.freeze({
    abitImmutableId: '~ad:' + sid, userPrincipalName:upn.toLowerCase(),
    samAccountName:sam.toLowerCase(), displayName,
    memberOf:Object.freeze([...new Set(result.groupSids)])
  });
}
