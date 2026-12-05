// cdp_login_flow.js — 过 CF 挑战 → 提交登录表单 → 在登录态页面执行探测表达式
// 用法: node tools/cdp_login_flow.js <port> <loginUrl> <ign> <outPrefix> <postJsFile>
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2];
const LOGIN_URL = process.argv[3];
const IGN = process.argv[4];
const OUT = process.argv[5];
const POST_JS = process.argv[6];
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0';

function req(method, path) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: PORT, path, method }, res => {
      let d = '';
      res.on('data', c => (d += c));
      res.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve(d); } });
    });
    r.on('error', reject); r.end();
  });
}

(async () => {
  const t = await req('PUT', '/json/new?about:blank');
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  let id = 0; const pending = new Map(); const reqMap = new Map();
  const send = (method, params = {}) => new Promise(res => { const n = ++id; pending.set(n, res); ws.send(JSON.stringify({ id: n, method, params })); });
  ws.addEventListener('message', ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result || m.error || {}); pending.delete(m.id); return; }
    if (m.method === 'Network.requestWillBeSent') {
      const p = m.params;
      reqMap.set(p.requestId, { url: p.request.url, method: p.request.method, postData: p.request.postData || null });
    }
    if (m.method === 'Network.responseReceived') {
      const r = reqMap.get(m.params.requestId);
      if (r) { r.status = m.params.response.status; r.ct = m.params.response.mimeType; }
    }
  });
  await new Promise(res => ws.addEventListener('open', res));
  await send('Network.enable'); await send('Page.enable'); await send('Runtime.enable');
  await send('Network.setUserAgentOverride', {
    userAgent: UA, acceptLanguage: 'en-US,en;q=0.9', platform: 'Win32',
    userAgentMetadata: {
      brands: [{ brand: 'Microsoft Edge', version: '158' }, { brand: 'Chromium', version: '158' }, { brand: 'Not?A_Brand', version: '99' }],
      fullVersionList: [{ brand: 'Microsoft Edge', version: '158.0.4370.45' }, { brand: 'Chromium', version: '158.0.4370.45' }, { brand: 'Not?A_Brand', version: '99.0.0.0' }],
      fullVersion: '158.0.4370.45', platform: 'Windows', platformVersion: '15.0.0', architecture: 'x86', model: '', mobile: false, bitness: '64', wow64: false
    }
  });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `Object.defineProperty(navigator,'webdriver',{get:()=>undefined});` });
  await send('Page.navigate', { url: LOGIN_URL });
  const t0 = Date.now();
  while (Date.now() - t0 < 45000) {
    await new Promise(r => setTimeout(r, 2500));
    const r = await send('Runtime.evaluate', { expression: 'document.title', returnByValue: true });
    const ti = (r.result && r.result.value) || '';
    console.log('challenge t=' + Math.round((Date.now() - t0) / 1000) + 's title=' + ti);
    if (ti && !/just a moment|请稍候/i.test(ti)) break;
  }

  const act = await send('Runtime.evaluate', {
    expression: `(() => { const i=document.querySelector('input[name="ign"]'); if(!i) return 'NO_INPUT'; i.value=${JSON.stringify(IGN)}; const f=i.closest('form'); f.submit(); return 'submitted'; })()`,
    returnByValue: true, userGesture: true
  });
  console.log('ACTION', JSON.stringify(act.result && act.result.value));
  await new Promise(r => setTimeout(r, 7000));

  const info = await send('Runtime.evaluate', { expression: `JSON.stringify({href:location.href,title:document.title,loggedIn:document.body.innerText.includes('Logout')||document.body.innerText.includes('Log out'),snippet:document.body.innerText.replace(/\\s+/g,' ').slice(0,600)})`, returnByValue: true });
  console.log('POST_LOGIN', info.result && info.result.value);

  if (POST_JS && fs.existsSync(POST_JS)) {
    const expr = fs.readFileSync(POST_JS, 'utf8');
    const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true, userGesture: true });
    if (r.exceptionDetails) console.log('EXC', JSON.stringify(r.exceptionDetails).slice(0, 500));
    const val = r.result ? r.result.value : null;
    if (OUT) fs.writeFileSync(OUT, typeof val === 'string' ? val : JSON.stringify(val, null, 2));
    console.log(typeof val === 'string' ? val.slice(0, 9000) : JSON.stringify(val, null, 2).slice(0, 9000));
  }
  const dom = await send('Runtime.evaluate', { expression: 'document.documentElement.outerHTML', returnByValue: true });
  if (OUT && dom.result && typeof dom.result.value === 'string') fs.writeFileSync(OUT + '.html', dom.result.value);
  fs.writeFileSync(OUT + '.net.json', JSON.stringify({ reqs: Array.from(reqMap.values()) }, null, 2));
  ws.close(); process.exit(0);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
