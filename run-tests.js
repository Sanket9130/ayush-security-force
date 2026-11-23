const { chromium } = require('playwright');
const https = require('https');

const SUPABASE_URL = 'https://dkpcwjpghctqllrwmbpm.supabase.co';
const ANON_KEY = 'sb_publishable_j5UCTkowLzr7zPYPwWItCQ_WfZa5Anu';
const FUNCTION_URL = `${SUPABASE_URL}/functions/v1/submit`;

function httpPost(url, data, headers = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const body = JSON.stringify(data);
    const req = https.request({
      hostname: u.hostname,
      port: 443,
      path: u.pathname + u.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        ...headers
      }
    }, (res) => {
      let d = '';
      res.on('data', chunk => d += chunk);
      res.on('end', () => resolve({ status: res.statusCode, body: d, headers: res.headers }));
    });
    req.on('error', (err) => resolve({ status: 0, error: err.message }));
    req.write(body);
    req.end();
  });
}

function httpGet(url, headers = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const req = https.request({
      hostname: u.hostname,
      port: 443,
      path: u.pathname + u.search,
      method: 'GET',
      headers: headers
    }, (res) => {
      let d = '';
      res.on('data', chunk => d += chunk);
      res.on('end', () => resolve({ status: res.statusCode, body: d, headers: res.headers }));
    });
    req.on('error', (err) => resolve({ status: 0, error: err.message }));
    req.end();
  });
}

async function run() {
  console.log('=== STARTING AYUSH SECURITY FORCE TEST SUITE ===\n');
  const browser = await chromium.launch({ headless: true });

  // TEST 8.i: Viewport Overflow Check (Site & Admin on 390px mobile and desktop)
  console.log('--- TEST 8.i: Viewport Overflow Check ---');
  {
    const page = await browser.newPage();
    
    // Site mobile 390px
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });
    const siteMobileOverflow = await page.evaluate(() => {
      const docW = document.documentElement.clientWidth;
      const scrollW = document.documentElement.scrollWidth;
      return { clientWidth: docW, scrollWidth: scrollW, hasOverflow: scrollW > docW };
    });
    console.log('Site Mobile (390px):', siteMobileOverflow);

    // Site desktop 1280px
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });
    const siteDesktopOverflow = await page.evaluate(() => {
      const docW = document.documentElement.clientWidth;
      const scrollW = document.documentElement.scrollWidth;
      return { clientWidth: docW, scrollWidth: scrollW, hasOverflow: scrollW > docW };
    });
    console.log('Site Desktop (1280px):', siteDesktopOverflow);

    // Admin mobile 390px
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('http://localhost:3001', { waitUntil: 'networkidle' });
    const adminMobileOverflow = await page.evaluate(() => {
      const docW = document.documentElement.clientWidth;
      const scrollW = document.documentElement.scrollWidth;
      return { clientWidth: docW, scrollWidth: scrollW, hasOverflow: scrollW > docW };
    });
    console.log('Admin Mobile (390px):', adminMobileOverflow);

    // Admin desktop 1280px
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('http://localhost:3001', { waitUntil: 'networkidle' });
    const adminDesktopOverflow = await page.evaluate(() => {
      const docW = document.documentElement.clientWidth;
      const scrollW = document.documentElement.scrollWidth;
      return { clientWidth: docW, scrollWidth: scrollW, hasOverflow: scrollW > docW };
    });
    console.log('Admin Desktop (1280px):', adminDesktopOverflow);

    const pass8i = !siteMobileOverflow.hasOverflow && !siteDesktopOverflow.hasOverflow &&
                   !adminMobileOverflow.hasOverflow && !adminDesktopOverflow.hasOverflow;
    console.log(`Result 8.i: ${pass8i ? 'PASSED' : 'FAILED'}\n`);
    await page.close();
  }

  // TEST 8.b: Invalid mobile (e.g. 12345)
  console.log('--- TEST 8.b: Invalid Mobile Check (Browser & Server) ---');
  {
    const page = await browser.newPage();
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });
    await page.fill('#qn', 'Test Applicant');
    await page.fill('#qm', '12345');
    await page.click('#qf button');
    
    const isBad = await page.evaluate(() => {
      const wrap = document.querySelector('#qm').closest('[data-m]');
      return wrap ? wrap.classList.contains('bad') : false;
    });
    console.log('Client-side invalid mobile marked .bad:', isBad);

    // Server-side direct HTTP check
    const serverRes = await httpPost(FUNCTION_URL, {
      type: 'inquiry',
      name: 'Test Applicant',
      phone: '12345'
    });
    console.log('Direct HTTP POST with phone 12345 -> Status:', serverRes.status, 'Body:', serverRes.body);

    const clientPass = isBad;
    console.log(`Result 8.b: Client-side validation: ${clientPass ? 'PASSED' : 'FAILED'}`);
    console.log(`Result 8.b: Server-side validation: ${serverRes.status === 400 ? 'PASSED' : 'FAILED / NOT READY (' + serverRes.status + ')'}\n`);
    await page.close();
  }

  // TEST 8.d: Anon key cannot select from inquiries or career_applications; resumes bucket private
  console.log('--- TEST 8.d: Anonymous Access Restriction via REST ---');
  {
    const inqRes = await httpGet(`${SUPABASE_URL}/rest/v1/inquiries?select=*`, {
      'apikey': ANON_KEY,
      'Authorization': `Bearer ${ANON_KEY}`
    });
    console.log('Anon SELECT inquiries -> Status:', inqRes.status, 'Body:', inqRes.body);

    const appRes = await httpGet(`${SUPABASE_URL}/rest/v1/career_applications?select=*`, {
      'apikey': ANON_KEY,
      'Authorization': `Bearer ${ANON_KEY}`
    });
    console.log('Anon SELECT career_applications -> Status:', appRes.status, 'Body:', appRes.body);

    const storageRes = await httpGet(`${SUPABASE_URL}/storage/v1/object/list/resumes`, {
      'apikey': ANON_KEY,
      'Authorization': `Bearer ${ANON_KEY}`
    });
    console.log('Anon Storage list resumes -> Status:', storageRes.status, 'Body:', storageRes.body);
    console.log('');
  }

  // TEST 8.j: Fallback to WhatsApp when API is blocked
  console.log('--- TEST 8.j: WhatsApp Fallback on API failure ---');
  {
    const page = await browser.newPage();
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });

    // Spy on window.open
    let openedUrl = '';
    await page.exposeFunction('spyOpen', (url) => { openedUrl = url; });
    await page.evaluate(() => {
      window.open = (u) => window.spyOpen(u);
    });

    // Abort the submit API call to simulate network failure
    await page.route('**/functions/v1/submit', route => route.abort());

    await page.fill('#qn', 'Fallback Tester');
    await page.fill('#qm', '9876543210');
    await page.fill('#qe', 'fallback@ayushsecurity.in');
    await page.click('#qf button');

    // Wait for message
    await page.waitForTimeout(1000);
    const msgText = await page.evaluate(() => {
      const msg = document.querySelector('#qf .msg');
      return msg ? msg.textContent : '';
    });

    console.log('Fallback window.open URL:', openedUrl);
    console.log('Fallback note message displayed:', msgText);

    const pass8j = openedUrl.includes('https://wa.me/917005008383') &&
                   msgText.includes('WhatsApp');
    console.log(`Result 8.j: ${pass8j ? 'PASSED' : 'FAILED'}\n`);
    await page.close();
  }

  // TEST 8.h: Honeypot submission
  console.log('--- TEST 8.h: Honeypot submission ---');
  {
    const serverRes = await httpPost(FUNCTION_URL, {
      type: 'inquiry',
      name: 'Spam Bot',
      phone: '9876543210',
      website: 'https://spambotsite.com'
    });
    console.log('Honeypot POST -> Status:', serverRes.status, 'Body:', serverRes.body);
    console.log('');
  }

  // TEST 8.g: Rate limit (9 rapid submissions)
  console.log('--- TEST 8.g: Rate limit test ---');
  {
    let lastStatus = 0;
    let lastBody = '';
    for (let i = 0; i < 9; i++) {
      const res = await httpPost(FUNCTION_URL, {
        type: 'inquiry',
        name: `Rate Tester ${i}`,
        phone: `987650000${i}`
      });
      lastStatus = res.status;
      lastBody = res.body;
    }
    console.log('9th submission -> Status:', lastStatus, 'Body:', lastBody);
    console.log('');
  }

  // TEST 8.c: Career form with file validation
  console.log('--- TEST 8.c: Career form client-side and server-side file rejection ---');
  {
    const exeRes = await httpPost(FUNCTION_URL, {
      type: 'application',
      name: 'Hacker',
      phone: '9876543210',
      resume: { name: 'malware.exe', size: 1024 }
    });
    console.log('Direct HTTP with .exe resume -> Status:', exeRes.status, 'Body:', exeRes.body);

    const bigRes = await httpPost(FUNCTION_URL, {
      type: 'application',
      name: 'Heavy Uploader',
      phone: '9876543210',
      resume: { name: 'resume.pdf', size: 5 * 1024 * 1024 }
    });
    console.log('Direct HTTP with 5 MB resume -> Status:', bigRes.status, 'Body:', bigRes.body);
    console.log('');
  }

  await browser.close();
  console.log('=== TEST RUN COMPLETED ===');
}

run().catch(console.error);

