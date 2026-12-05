// cdp_flow.js — 打开页面(带 UA 覆盖过 CF 挑战)，等待后执行一段 JS 动作，再抓网络+DOM
// 用法: node tools/cdp_flow.js <port> <url> <outPrefix> <jsFile> <waitBeforeMs> <waitAfterMs>
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2];
const URL_ = process.argv[3];
const OUT = process.argv[4];
const JSFILE = process.argv[5];
const WAIT_BEFORE = Number(process.argv[6] || 8000);
const WAIT_AFTER = Number(process.argv[7] || 8000);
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
  const reqMap = new Map();
  const send = (method, params = {}) => new Promise(res => {
    const n = ++id; pending.set(n, res);
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  ws.addEventListener('message', ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result || m.error || {}); pending.delete(m.id); return; }
    if (m.method === 'Network.requestWillBeSent') {
      const p = m.params;
      reqMap.set(p.requestId, { url: p.request.url, method: p.request.method, type: p.type, postData: p.request.postData || null, headers: p.request.headers });
    }
    if (m.method === 'Network.responseReceived') {
      const r = reqMap.get(m.params.requestId);
      if (r) { r.status = m.params.response.status; r.mimeType = m.params.response.mimeType; r.respHeaders = m.params.response.headers; }
    }
  });
  await new Promise(res => ws.addEventListener('open', res));
  await send('Network.enable');
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Network.setUserAgentOverride', {
    userAgent: UA, acceptLanguage: 'en-US,en;q=0.9', platform: 'Win32',
    userAgentMetadata: {
      brands: [{ brand: 'Microsoft Edge', version: '158' }, { brand: 'Chromium', version: '158' }, { brand: 'Not?A_Brand', version: '99' }],
      fullVersionList: [{ brand: 'Microsoft Edge', version: '158.0.4370.45' }, { brand: 'Chromium', version: '158.0.4370.45' }, { brand: 'Not?A_Brand', version: '99.0.0.0' }],
      fullVersion: '158.0.4370.45', platform: 'Windows', platformVersion: '15.0.0', architecture: 'x86', model: '', mobile: false, bitness: '64', wow64: false
    }
  });
  await send('Page.addScriptToEvaluateOnNewDocument', {
    source: `Object.defineProperty(navigator,'webdriver',{get:()=>undefined});Object.defineProperty(navigator,'plugins',{get:()=>[1,2,3,4,5]});`
  });
  await send('Page.navigate', { url: URL_ });

  const t0 = Date.now();
  while (Date.now() - t0 < 45000) {
    await new Promise(r => setTimeout(r, 2500));
    const r = await send('Runtime.evaluate', { expression: 'document.title', returnByValue: true });
    const title = (r.result && r.result.value) || '';
    console.log('t=' + Math.round((Date.now() - t0) / 1000) + 's title=' + title);
    if (title && !/just a moment|请稍候/i.test(title)) break;
  }
  await new Promise(r => setTimeout(r, Math.max(0, WAIT_BEFORE - (Date.now() - t0))));

  if (JSFILE && fs.existsSync(JSFILE)) {
    const expr = fs.readFileSync(JSFILE, 'utf8');
    const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true, userGesture: true });
    console.log('ACTION', JSON.stringify(r.result || r.exceptionDetails || {}).slice(0, 800));
  }
  await new Promise(r => setTimeout(r, WAIT_AFTER));

  const info = await send('Runtime.evaluate', {
    expression: `JSON.stringify({href:location.href,title:document.title,cookies:document.cookie,bodyText:(document.body?document.body.innerText:'').slice(0,2500)})`,
    returnByValue: true
  });
  const dom = await send('Runtime.evaluate', { expression: 'document.documentElement.outerHTML', returnByValue: true });
  const out = { target: URL_, at: new Date().toISOString(), info: info.result ? info.result.value : null, requests: Array.from(reqMap.values()) };
  fs.writeFileSync(OUT + '.net.json', JSON.stringify(out, null, 2));
  if (dom.result && typeof dom.result.value === 'string') fs.writeFileSync(OUT + '.html', dom.result.value);
  console.log('SAVED', OUT);
  console.log('INFO', out.info);
  for (const r of out.requests) console.log(r.status || '-', r.method, r.url.slice(0, 140), r.postData ? '| BODY ' + String(r.postData).slice(0, 120) : '');
  ws.close(); process.exit(0);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
