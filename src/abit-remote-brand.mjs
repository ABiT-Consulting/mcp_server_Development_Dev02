export const REMOTE_BRAND = Object.freeze({
  name: 'ABiT Remote',
  initials: 'AR',
  logoPath: '/assets/ar-logo.png'
});

export const remoteBrandHead =
  '<meta name="application-name" content="ABiT Remote">' +
  '<meta name="theme-color" content="#102347">' +
  '<link rel="icon" type="image/png" href="/assets/ar-logo.png">' +
  '<link rel="apple-touch-icon" href="/assets/ar-logo.png">';

export const remoteBrandStyles =
  '.ar-brand{display:inline-flex;align-items:center;gap:12px;max-width:100%;color:#162438;text-decoration:none}' +
  '.ar-brand:hover{text-decoration:none}' +
  '.ar-brand:focus-visible{outline:3px solid #76a7ff;outline-offset:5px;border-radius:10px}' +
  '.ar-brand-mark{display:block;width:44px;height:44px;flex:none;object-fit:contain;border-radius:12px}' +
  '.ar-brand-copy{display:block;min-width:0}' +
  '.ar-brand-name{display:block;font-size:19px;line-height:1.2;font-weight:750;letter-spacing:-.45px}' +
  '.ar-brand-caption{display:block;margin-top:4px;color:#526177;font-size:10px;font-weight:600;line-height:1.4;letter-spacing:1.1px;text-transform:uppercase}' +
  '@media(max-width:420px){.ar-brand{gap:10px}.ar-brand-mark{width:40px;height:40px}.ar-brand-name{font-size:18px}.ar-brand-caption{font-size:9px;letter-spacing:.8px}}';

export function renderRemoteBrand() {
  return '<a class="ar-brand" href="/" aria-label="ABiT Remote home">' +
    '<img class="ar-brand-mark" src="/assets/ar-logo.png" alt="" width="44" height="44" decoding="async">' +
    '<span class="ar-brand-copy"><span class="ar-brand-name">ABiT Remote</span>' +
    '<span class="ar-brand-caption">Secure server access</span></span></a>';
}
