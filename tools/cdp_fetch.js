// cdp_fetch.js — 过 CF 挑战后，在页面上下文里执行任意 fetch 请求并回传结果
// 用法: node tools/cdp_fetch.js <port> <bootstrapUrl> <jsFileWithExpression> <outPrefix>
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2];
const BOOT = process.argv[3];
const JSFILE = process.argv[4];
const OUT = process.argv[5];
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0';

function req(method, path) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: PORT, path, method }, res => {
      let d = '';
      res.on('data', c => (d += c));
      res.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve(d); } });
    });
    r.on('error', reject);
    r.end();
  });
}

(async () => {
  const t = await req('PUT', '/json/new?about:blank');
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  let id = 0;
  const pending = new Map();
  const send = (method, params = {}) => new Promise(res => {
    const n = ++id; pending.set(n, res);
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  ws.addEventListener('message', ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result || m.error || {}); pending.delete(m.id); }
  });
  await new Promise(res => ws.addEventListener('open', res));
  await send('Page.enable'); await send('Runtime.enable');
  await send('Network.setUserAgentOverride', {
    userAgent: UA, acceptLanguage: 'en-US,en;q=0.9', platform: 'Win32',
    userAgentMetadata: {
      brands: [{ brand: 'Microsoft Edge', version: '158' }, { brand: 'Chromium', version: '158' }, { brand: 'Not?A_Brand', version: '99' }],
      fullVersionList: [{ brand: 'Microsoft Edge', version: '158.0.4370.45' }, { brand: 'Chromium', version: '158.0.4370.45' }, { brand: 'Not?A_Brand', version: '99.0.0.0' }],
      fullVersion: '158.0.4370.45', platform: 'Windows', platformVersion: '15.0.0', architecture: 'x86', model: '', mobile: false, bitness: '64', wow64: false
    }
  });
  await send('Page.addScriptToEvaluateOnNewDocument', {
    source: `Object.defineProperty(navigator,'webdriver',{get:()=>undefined});`
  });
  await send('Page.navigate', { url: BOOT });
  const t0 = Date.now();
  while (Date.now() - t0 < 40000) {
    await new Promise(r => setTimeout(r, 2500));
    const r = await send('Runtime.evaluate', { expression: 'document.title', returnByValue: true });
    const title = (r.result && r.result.value) || '';
    if (title && !/just a moment|请稍候/i.test(title)) break;
  }
  console.log('booted on', BOOT, 'after', Math.round((Date.now() - t0) / 1000) + 's');

  const expr = fs.readFileSync(JSFILE, 'utf8');
  const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true, userGesture: true });
  if (r.exceptionDetails) console.log('EXC', JSON.stringify(r.exceptionDetails).slice(0, 600));
  const val = r.result ? r.result.value : null;
  if (OUT) fs.writeFileSync(OUT, typeof val === 'string' ? val : JSON.stringify(val, null, 2));
  console.log(typeof val === 'string' ? val.slice(0, 8000) : JSON.stringify(val, null, 2).slice(0, 8000));
  ws.close(); process.exit(0);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
