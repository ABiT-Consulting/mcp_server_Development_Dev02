const fs=require('fs');
const path='C:\\Users\\Jimran\\ABIT_DEV_AGENT_REPOS\\ABiT-Consulting\\sbodesk-sap-b1-enter\\src\\main.tsx';
let s=fs.readFileSync(path,'utf8');
const start=s.indexOf('Promise.resolve(window.__SBODESK_PREBOOT_READY__)');
if(start<0) throw new Error('start missing');
const end=s.indexOf('\n', s.indexOf('.then(renderApp)', start))+1;
const old=s.slice(start,end).trimEnd();
const neu=`let hasRenderedApp = false

const renderAppOnce = () => {
  if (hasRenderedApp) return
  hasRenderedApp = true
  renderApp()
}

const PREBOOT_TIMEOUT_MS = 2000

Promise.race([
  Promise.resolve(window.__SBODESK_PREBOOT_READY__),
  new Promise((resolve) => setTimeout(() => {
    console.warn('[SBODESK] Preboot initialization timeout; continuing with application startup.')
    resolve(undefined)
  }, PREBOOT_TIMEOUT_MS))
])
  .catch((error) => {
    console.warn('[SBODESK] Preboot initialization failed; continuing with application startup.', error)
  })
  .then(renderAppOnce)`;
s=s.replace(old,neu);
fs.writeFileSync(path,s);
console.log('patched');
