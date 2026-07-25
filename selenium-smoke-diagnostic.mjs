import { Builder, By, until } from 'file:///C:/Users/Jimran/ABIT_DEV_AGENT_REPOS/ABiT-Consulting/sbodesk-sap-b1-enter/node_modules/selenium-webdriver/index.js'
import chrome from 'file:///C:/Users/Jimran/ABIT_DEV_AGENT_REPOS/ABiT-Consulting/sbodesk-sap-b1-enter/node_modules/selenium-webdriver/chrome.js'

const BASE_URL = process.env.SBODESK_URL || 'http://localhost:5173/'
const USERNAME = process.env.SBODESK_USERNAME || 'admin'
const PASSWORD = process.env.SBODESK_PASSWORD || 'serenity'
const DATABASE_LABEL = process.env.SBODESK_DATABASE_LABEL || ''
const DATABASE_INDEX = Number(process.env.SBODESK_DATABASE_INDEX || '0')
const HEADLESS = String(process.env.SBODESK_HEADLESS || 'true').toLowerCase() !== 'false'
const TIMEOUT_MS = Number(process.env.SBODESK_TIMEOUT_MS || '30000')
const VIEWPORT = process.env.SBODESK_VIEWPORT || '1400,900'

const [VIEWPORT_WIDTH, VIEWPORT_HEIGHT] = VIEWPORT.split(',').map((value) => Number(value.trim()))

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

const isElementPresent = async (driver, locator) => {
  const matches = await driver.findElements(locator)
  return matches.length > 0
}

const waitForDocumentReady = async (driver) => {
  console.log('WAIT_START'); console.log('URL', await driver.getCurrentUrl());
    await driver.wait(async () => {
    const readyState = await driver.executeScript('return document.readyState')
    return readyState === 'interactive' || readyState === 'complete'
  }, TIMEOUT_MS)
}

const waitForAppMount = async (driver) => {
  console.log('WAIT_START'); console.log('URL', await driver.getCurrentUrl());
    await driver.wait(async () => {
    const state = await driver.executeScript(`
      const loader = document.getElementById('boot-loader');
      const hidden = !loader || loader.getAttribute('data-hidden') === 'true';
      const root = document.getElementById('root');
      const mounted = !!(root && root.children && root.children.length > 0);
      return hidden && mounted;
    `)
    return Boolean(state)
  }, TIMEOUT_MS)
}

const dumpPageDiagnostics = async (driver) => {
  try {
    const url = await driver.getCurrentUrl()
    const title = await driver.getTitle()
    const text = await driver.executeScript('return document.body ? document.body.innerText : ""')
    const snippet = String(text || '').replace(/\s+/g, ' ').trim().slice(0, 800)
    console.log(`Page URL: ${url}`)
    console.log(`Page title: ${title}`)
    console.log(`Page text (snippet): ${snippet}`)
  } catch (err) {
    console.log('Failed to capture page diagnostics:', err?.message || err)
  }
}

const findByText = async (driver, text) => {
  const locator = By.xpath(`//*[normalize-space()="${text}"]`)
  return driver.findElements(locator)
}

const clickSidebarItem = async (driver, label) => {
  const locator = By.xpath(`//button[.//span[normalize-space()="${label}"]]`)
  const buttons = await driver.findElements(locator)
  if (buttons.length > 0) {
    await buttons[0].click()
    return true
  }
  return false
}

const selectDatabase = async (driver) => {
  const trigger = await driver.findElements(By.css('#database'))
  if (trigger.length === 0) return false

  const tagName = (await trigger[0].getTagName()).toLowerCase()
  if (tagName === 'select') {
    const options = await trigger[0].findElements(By.css('option'))
    const selectableOptions = []
    for (const option of options) {
      const value = (await option.getAttribute('value')) || ''
      if (value.trim()) selectableOptions.push(option)
    }

    if (selectableOptions.length === 0) return false

    let chosen = selectableOptions[DATABASE_INDEX] || selectableOptions[0]
    if (DATABASE_LABEL) {
      for (const option of selectableOptions) {
        const text = await option.getText()
        if (text.trim() === DATABASE_LABEL.trim()) {
          chosen = option
          break
        }
      }
    }

    const value = await chosen.getAttribute('value')
    await driver.executeScript(`
      const select = arguments[0]
      select.value = arguments[1]
      select.dispatchEvent(new Event('change', { bubbles: true }))
    `, trigger[0], value)
    return true
  }

  await trigger[0].click()

  const options = await driver.wait(
    driver.findElements(By.css('ui5-option')),
    TIMEOUT_MS
  )

  if (DATABASE_LABEL) {
    for (const option of options) {
      const text = await option.getText()
      if (text.trim() === DATABASE_LABEL.trim()) {
        await option.click()
        return true
      }
    }
  }

  const chosen = options[DATABASE_INDEX] || options[0]
  if (chosen) {
    await chosen.click()
    return true
  }

  return false
}

const main = async () => {
  const options = new chrome.Options()
  if (HEADLESS) {
    options.addArguments('--headless=new')
  }
  options.addArguments(
    '--disable-gpu',
    '--no-sandbox',
    '--disable-dev-shm-usage',
    `--window-size=${VIEWPORT_WIDTH || 1400},${VIEWPORT_HEIGHT || 900}`
  )

  const driver = await new Builder()
    .forBrowser('chrome')
    .setChromeOptions(options)
    .build()

  try {
    await driver.manage().setTimeouts({
      implicit: 0,
      pageLoad: TIMEOUT_MS,
      script: TIMEOUT_MS
    })

    await driver.get(BASE_URL)
    await waitForDocumentReady(driver)
    await waitForAppMount(driver)

    const grnRoute = '/dashboard/inventory-goods-receipts'
    await driver.get(new URL(grnRoute, BASE_URL).toString())
    await waitForDocumentReady(driver)
    await waitForAppMount(driver)

    console.log('WAIT_START'); console.log('URL', await driver.getCurrentUrl());
    await driver.wait(async () => {
      const url = await driver.getCurrentUrl()
      return url.includes('/login') || url.includes(grnRoute)
    }, TIMEOUT_MS)

    const currentUrlAfterDirect = await driver.getCurrentUrl()
    if (!currentUrlAfterDirect.includes('/login') && !currentUrlAfterDirect.includes(grnRoute)) {
      throw new Error(`Unexpected URL after direct GRN navigation: ${currentUrlAfterDirect}`)
    }

    const loginLocator = By.css('ui5-input#username')
    const dashboardLocator = By.css('[data-slot="sidebar-wrapper"]')
    const proxyOfflineLocator = By.xpath('//*[normalize-space()="Proxy API unreachable"]')
    const signInButtonLocator = By.xpath('//button[contains(normalize-space(.), "Sign In")]')

    try {
      console.log('WAIT_START'); console.log('URL', await driver.getCurrentUrl());
    await driver.wait(async () => {
        if (await isElementPresent(driver, loginLocator)) return true
        if (await isElementPresent(driver, dashboardLocator)) return true
        if (await isElementPresent(driver, proxyOfflineLocator)) return true
        if (await isElementPresent(driver, signInButtonLocator)) return true
        return false
      }, TIMEOUT_MS)
    } catch {
      await dumpPageDiagnostics(driver)
      throw new Error('Timed out waiting for login or dashboard UI.')
    }

    if (await isElementPresent(driver, loginLocator)) {
      await selectDatabase(driver)

      const setUi5InputValue = async (selector, value) => {
        const result = await driver.executeScript(`
          const host = document.querySelector(arguments[0]);
          if (!host) throw new Error('Missing ' + arguments[0]);
          host.value = arguments[1];
          const shadowInput = host.shadowRoot && host.shadowRoot.querySelector('input');
          if (shadowInput) {
            const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
            setter.call(shadowInput, arguments[1]);
            shadowInput.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
            shadowInput.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
          }
          host.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
          host.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
          return host.value;
        `, selector, value);
        if (result !== value) throw new Error(`UI5 value not set for ${selector}: ${result}`);
        return result;
      };

      const usernameValue = await setUi5InputValue('ui5-input#username', USERNAME);
      const passwordValue = await setUi5InputValue('ui5-input#password', PASSWORD);
      console.log('UI5 values verified', usernameValue, passwordValue ? 'password-set' : 'password-empty');

      const signInButtons = await driver.findElements(signInButtonLocator)
      if (signInButtons.length > 0) {
        await signInButtons[0].click()
      }
    }

    console.log('WAIT_START'); console.log('URL', await driver.getCurrentUrl());
    await driver.wait(async () => {
      if (await isElementPresent(driver, dashboardLocator)) return true
      if (await isElementPresent(driver, By.css('[data-slot="alert"]'))) return true
      return false
    }, TIMEOUT_MS)

    if (await isElementPresent(driver, By.css('[data-slot="alert"]'))) {
      const alertText = await driver.findElement(By.css('[data-slot="alert"]')).getText()
      console.error(`Login alert: ${alertText}`)
      return
    }

    await driver.wait(until.elementLocated(dashboardLocator), TIMEOUT_MS)
    await sleep(1500)

    await driver.get(new URL(grnRoute, BASE_URL).toString())
    await waitForDocumentReady(driver)
    await driver.wait(async () => {
      const text = await driver.findElement(By.css('body')).getText()
      return text.includes('Inventory Counting') || text.includes('Goods Receipt') || text.includes('Dashboard')
    }, TIMEOUT_MS)

    const fs = await import('node:fs/promises')
    await fs.mkdir('C:/Code/mcp-dev02-server/selenium-artifacts', { recursive: true })
    await fs.writeFile('C:/Code/mcp-dev02-server/selenium-artifacts/inventory-url.txt', await driver.getCurrentUrl())
    await fs.writeFile('C:/Code/mcp-dev02-server/selenium-artifacts/inventory-title.txt', await driver.getTitle())
    const visibleText = await driver.executeScript('return document.body ? document.body.innerText : ""')
    await fs.writeFile('C:/Code/mcp-dev02-server/selenium-artifacts/inventory-body.txt', String(visibleText).slice(0,50000))
    await fs.writeFile('C:/Code/mcp-dev02-server/selenium-artifacts/inventory-source.html', await driver.getPageSource())
    await fs.writeFile('C:/Code/mcp-dev02-server/selenium-artifacts/inventory-console.txt', JSON.stringify(await driver.manage().logs().get('browser').catch(() => []), null, 2))
    await driver.takeScreenshot().then((data) => fs.writeFile('C:/Code/mcp-dev02-server/selenium-artifacts/inventory.png', data, 'base64'))
    console.log('ARTIFACTS_WRITTEN')
    const grnRows = await driver.findElements(By.css('table tbody tr'))
    if (grnRows.length === 0) {
      throw new Error('Expected at least one GRN row on Goods Receipt page.')
    }

    const logs = await driver.executeScript('return window.__sbodeskErrorLogs || []')
    const severeLogs = await driver.manage().logs().get('browser').catch(() => [])
    const uncaught = severeLogs.filter((entry) => {
      const msg = String(entry.message || '')
      return /uncaught|unhandled|TypeError|ReferenceError|SyntaxError/i.test(msg)
    })
    if (uncaught.length > 0) {
      throw new Error(`Found uncaught browser exceptions: ${JSON.stringify(uncaught.slice(0, 3))}`)
    }
    if (logs.length) {
      console.log('SBODESK error logs:')
      console.log(JSON.stringify(logs, null, 2))
    } else {
      console.log('No SBODESK error logs found.')
    }
  } finally {
    await driver.quit()
  }
}

main().catch(async (err) => {
  console.error(err)
  try {
    const fs = await import('node:fs/promises')
    await fs.mkdir('selenium-artifacts', { recursive: true })
    await fs.writeFile('selenium-artifacts/error.txt', String(err?.stack || err))
  } catch {}
  process.exitCode = 1
})






