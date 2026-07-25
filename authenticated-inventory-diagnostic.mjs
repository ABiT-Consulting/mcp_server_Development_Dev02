import { Builder, By } from 'file:///C:/Users/Jimran/ABIT_DEV_AGENT_REPOS/ABIT-Consulting/sbodesk-sap-b1-enter/node_modules/selenium-webdriver/index.js'
import chrome from 'file:///C:/Users/Jimran/ABIT_DEV_AGENT_REPOS/ABIT-Consulting/sbodesk-sap-b1-enter/node_modules/selenium-webdriver/chrome.js'
import fs from 'node:fs/promises'

const base = process.env.SBODESK_URL || 'https://demo.sbodesk.com/'
const out = 'C:/Code/mcp-dev02-server/selenium-artifacts'
const timeout = 30000

const setUi5 = async (driver, selector, value) => driver.executeScript(`
 const host=document.querySelector(arguments[0]);
 if(!host) throw new Error('missing '+arguments[0]);
 host.value=arguments[1];
 const input=host.shadowRoot && host.shadowRoot.querySelector('input');
 if(input){const s=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;s.call(input,arguments[1]);input.dispatchEvent(new Event('input',{bubbles:true,composed:true}));input.dispatchEvent(new Event('change',{bubbles:true,composed:true}));}
 host.dispatchEvent(new Event('input',{bubbles:true,composed:true}));host.dispatchEvent(new Event('change',{bubbles:true,composed:true}));
 return host.value;
`, selector, value)

const driver = await new Builder().forBrowser('chrome').setChromeOptions(new chrome.Options().addArguments('--headless=new','--no-sandbox','--window-size=1400,900')).build()
try {
 await fs.mkdir(out,{recursive:true})
 await driver.get(base)
 await driver.wait(async()=>await driver.findElements(By.css('ui5-input#username')).then(x=>x.length>0), timeout)
 await driver.findElements(By.css('#database')).then(async x=>{if(x[0]) await x[0].click()})
 await setUi5(driver,'ui5-input#username',process.env.SBODESK_USERNAME || 'admin')
 await setUi5(driver,'ui5-input#password',process.env.SBODESK_PASSWORD || 'serenity')
 const buttons=await driver.findElements(By.xpath('//button[contains(normalize-space(.),"Sign In")]'))
 if(buttons[0]) await buttons[0].click()
 await driver.get(new URL('/dashboard/inventory-counting',base).toString())
 await fs.writeFile(`${out}/inventory-url.txt`,await driver.getCurrentUrl())
 await fs.writeFile(`${out}/inventory-title.txt`,await driver.getTitle())
 await fs.writeFile(`${out}/inventory-body.txt`,await driver.executeScript('return document.body.innerText||""'))
 await fs.writeFile(`${out}/inventory-source.html`,await driver.getPageSource())
 await driver.takeScreenshot().then(x=>fs.writeFile(`${out}/inventory.png`,x,'base64'))
 console.log('AUTH_ARTIFACTS_WRITTEN')
} finally { await driver.quit() }
