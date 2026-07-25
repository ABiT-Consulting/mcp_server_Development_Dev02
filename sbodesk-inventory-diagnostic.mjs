import { Builder } from 'file:///C:/Users/Jimran/ABIT_DEV_AGENT_REPOS/ABiT-Consulting/sbodesk-sap-b1-enter/node_modules/selenium-webdriver/index.js'
import chrome from 'file:///C:/Users/Jimran/ABIT_DEV_AGENT_REPOS/ABiT-Consulting/sbodesk-sap-b1-enter/node_modules/selenium-webdriver/chrome.js'
import fs from 'node:fs/promises'
const out='C:/Code/mcp-dev02-server/selenium-artifacts'
const driver=await new Builder().forBrowser('chrome').setChromeOptions(new chrome.Options().addArguments('--headless=new','--no-sandbox','--window-size=1400,900')).build()
try{await fs.mkdir(out,{recursive:true});await driver.get(new URL('/dashboard/inventory-goods-receipts',process.env.SBODESK_URL||'https://demo.sbodesk.com/').toString());await fs.writeFile(`${out}/inventory-url.txt`,await driver.getCurrentUrl());await fs.writeFile(`${out}/inventory-title.txt`,await driver.getTitle());await fs.writeFile(`${out}/inventory-body.txt`,await driver.executeScript('return document.body.innerText||""'));await fs.writeFile(`${out}/inventory-source.html`,await driver.getPageSource());await driver.takeScreenshot().then(x=>fs.writeFile(`${out}/inventory.png`,x,'base64'));console.log('ARTIFACTS_WRITTEN')}finally{await driver.quit()}
// end
