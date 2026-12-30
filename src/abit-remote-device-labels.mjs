import { isIP } from 'node:net';

const fault = (code, message, status) => Object.assign(new Error(message), { code, status });
const invalidAlias = () => fault('INVALID_ARGUMENT', 'Use a domain, IP address, host:port or a custom alias. Attach any port to its hostname or IP address.', 400);
const labelPattern = /^[\p{L}\p{M}\p{N}][\p{L}\p{M}\p{N} ._()\-]{0,63}$/u;
const dnsLabelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export const MAX_LOOKUP_REFERENCES = 16;
export const MAX_LOOKUP_LENGTH = 259;
const key = value => value.trim().normalize('NFC').toLowerCase();

function isDnsName(value) {
  return value.length <= 253 && value.split('.').every(part => dnsLabelPattern.test(part)) &&
    (!/^[\d.]+$/.test(value) || isIP(value) === 4);
}
function canonicalIpv6(value) {
  // URL parsing only canonicalizes an already validated numeric literal. It never connects.
  if (!/^[0-9a-f:.]+$/.test(value) || isIP(value) !== 6) throw invalidAlias();
  return new URL('http://[' + value + ']').hostname.slice(1, -1);
}
export function normalizeEndpointAlias(value) {
  if (typeof value !== 'string' || value.length > MAX_LOOKUP_LENGTH) throw invalidAlias();
  const match = /^(\[[a-f0-9:.]+\]|[a-z0-9.-]{1,253}):([1-9][0-9]{0,4})$/.exec(key(value));
  if (!match || Number(match[2]) > 65535) throw invalidAlias();
  const host = match[1];
  if (host.startsWith('[')) return '[' + canonicalIpv6(host.slice(1, -1)) + ']:' + match[2];
  if (!isDnsName(host)) throw invalidAlias();
  return host + ':' + match[2];
}
export function normalizeDeviceReference(value) {
  if (typeof value !== 'string' || value.length > MAX_LOOKUP_LENGTH) throw invalidAlias();
  const reference = key(value);
  if (reference.startsWith('[') && reference.endsWith(']')) return canonicalIpv6(reference.slice(1, -1));
  if (isIP(reference) === 6) return canonicalIpv6(reference);
  if (reference.includes(':')) return normalizeEndpointAlias(reference);
  if (!reference || (/^[\d.]+$/.test(reference) && isIP(reference) !== 4)) throw invalidAlias();
  if (isDnsName(reference) || labelPattern.test(reference)) return reference;
  throw invalidAlias();
}
export function deviceLabelInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).some(field => !['device_id', 'display_name', 'endpoint_alias', 'lookup_references'].includes(field)) ||
      typeof input.device_id !== 'string' || !input.device_id.startsWith('node/') || input.device_id.length > 512 ||
      typeof input.display_name !== 'string' || input.display_name.length > 64 ||
      (input.endpoint_alias !== undefined && (typeof input.endpoint_alias !== 'string' || input.endpoint_alias.length > MAX_LOOKUP_LENGTH)) ||
      (input.lookup_references !== undefined && (!Array.isArray(input.lookup_references) || input.lookup_references.length > MAX_LOOKUP_REFERENCES))) {
    throw fault('INVALID_ARGUMENT', 'Select a device and enter a display name and up to 16 lookup references.', 400);
  }
  const displayName = input.display_name.trim().normalize('NFC');
  if (displayName && !labelPattern.test(displayName)) {
    throw fault('INVALID_ARGUMENT', 'Use letters, numbers, spaces or . _ ( ) - in the display name.', 400);
  }
  const endpointAlias = input.endpoint_alias === undefined ? undefined
    : input.endpoint_alias.trim() ? normalizeEndpointAlias(input.endpoint_alias) : '';
  const lookupReferences = input.lookup_references === undefined ? undefined
    : [...new Set(input.lookup_references.map(normalizeDeviceReference))];
  return { displayName, endpointAlias, lookupReferences };
}
export function resolveDeviceReference(devices, reference) {
  const value = normalizeDeviceReference(reference);
  const matches = devices.filter(device => [device.name, device.agentName, device.endpointAlias, ...(device.lookupReferences || [])]
    .some(item => typeof item === 'string' && key(item) === value));
  if (matches.length !== 1) {
    throw matches.length
      ? fault('DEVICE_REFERENCE_AMBIGUOUS', 'More than one visible device has this reference. Choose the exact device ID from list_devices.', 409)
      : fault('DEVICE_REFERENCE_NOT_FOUND', 'No visible device has that exact name or saved lookup reference. Check list_devices.', 404);
  }
  return matches[0];
}
