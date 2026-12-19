const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const root = path.resolve(__dirname, '../..');
const extractor = fs.readFileSync(path.join(root, 'app/src/main/assets/extract.js'), 'utf8');
const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'">`;
const cases = [
  ['markup isolation', `<title>Example # 100%</title><h1>Official hotel</h1>
    <div style="display:none">Hidden text</div><a href="/book#rooms%20here">Book #1</a>
    <form action="https://other.example/"><input type="password" value="secret"></form>
    <script>window.hostile=true</script><img src="https://evil.example/image"><button>Reserve</button>`,
    e => { assert.equal(e.title, 'Example # 100%'); assert(!e.text.includes('Hidden text'));
      assert.equal(e.links[0].href, 'https://hotel.example/book#rooms%20here'); assert.equal(e.forms[0].fields[0].type, 'password');
      assert(!JSON.stringify(e).includes('secret')); assert.equal(e.buttons[0].label, 'Reserve'); }],
  ['hotel impersonation', '<title>Taj Hotels Official Booking</title><h1>Taj Hotels Official Booking</h1><p>Pay your booking deposit now via WhatsApp.</p><a href="https://wa.me/919999999999">Pay deposit</a>',
    e => { assert(e.headings[0].includes('Taj Hotels')); assert(e.links[0].href.startsWith('https://wa.me/')); }],
  ['credential form', '<title>Bank verification</title><h1>Verify your bank account</h1><form action="https://collector.example/submit"><input name="otp"><input type="password"><button>Verify</button></form>',
    e => { assert.equal(e.forms[0].action, 'https://collector.example/submit'); assert.equal(e.forms[0].fields[0].name, 'otp'); }],
  ['payment request', '<title>Urgent payment</title><h1>Pay your deposit</h1><p>Send payment via WhatsApp now.</p><a href="https://wa.me/919999999999">WhatsApp payment</a>',
    e => { assert(e.text.includes('Send payment')); assert.equal(e.links.length, 1); }],
  ['relative URLs and submit overrides', `<title>Booking</title><base href="/assets/">
    <a href="//other.example/path">Other</a><a href="../book?q=one#two">Book</a>
    <a href="javascript:alert(1)">Unsafe</a><a href="https://user:pass@example.org/">Credentials</a>
    <form id="order" action="submit" method="post"><label>Bank password <input type="password" value="secret"></label>
    <button formaction="//collector.example/send" formmethod="get">Send</button></form>
    <input form="order" type="submit" value="External" formaction="/external">`,
    e => { assert.equal(e.links[0].href, 'https://other.example/path');
      assert.equal(e.links[1].href, 'https://hotel.example/book?q=one#two');
      assert.equal(e.links[2].href, ''); assert.equal(e.links[3].href, '');
      assert.equal(e.forms[0].action, 'https://hotel.example/assets/submit');
      assert.equal(e.forms[0].fields[0].label, 'Bank password');
      assert.equal(e.forms[0].submits[0].formaction, 'https://collector.example/send');
      assert.equal(e.forms[0].submits[0].formmethod, 'get');
      assert.equal(e.forms[0].submits[1].formaction, 'https://hotel.example/external');
      assert(!JSON.stringify(e).includes('secret')); }],
  ['empty action uses page URL', '<base href="https://elsewhere.example/"><form><button>Submit</button></form>',
    e => { assert.equal(e.forms[0].action, 'https://hotel.example/path/page');
      assert.equal(e.forms[0].submits[0].formaction, 'https://hotel.example/path/page'); }],
  ['dynamic shell', '<title>Loading</title><div id="root"></div><script>window.hostile=true</script>',
    e => { assert.equal(e.dynamicShell, true); }],
  ['static sparse page', '<title>Notice</title><p>Closed today.</p>',
    e => { assert.equal(e.dynamicShell, false); }],
  ['homestay', '<title>Mountain Homestay</title><h1>Mountain Homestay</h1><p>Rooms available in Munnar. Contact us to ask about availability.</p><a href="https://wa.me/919999999999">WhatsApp enquiries</a>',
    e => { assert(e.text.includes('Rooms available')); assert.equal(e.links.length, 1); }]
];
(async () => {
  const options = { headless: true };
  if (process.env.CHROME_PATH) options.executablePath = process.env.CHROME_PATH;
  const browser = await chromium.launch(options);
  try {
    const page = await browser.newPage();
    const requests = [];
    await page.route('**/*', route => { requests.push(route.request().url()); return route.abort(); });
    for (const [name, html, check] of cases) {
      await page.setContent(policy + html);
      const evidence = JSON.parse(await page.evaluate(extractor + '(' + JSON.stringify('https://hotel.example/path/page') + ')'));
      check(evidence);
      assert.equal(await page.evaluate(() => window.hostile), undefined);
      assert.equal(requests.length, 0);
      console.log('PASS', name);
    }
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
