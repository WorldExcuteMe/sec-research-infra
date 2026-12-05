// cdp_store.js — 带 UA 覆盖 + Turnstile 点击尝试，抓 store 页面
// 用法: node tools/cdp_store.js <port> <url> <outPrefix>
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2] || '9333';
const URL_ = process.argv[3];
const OUT = process.argv[4] || 'runs/mcsrranked/store';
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
    const n = ++id;
    pending.set(n, res);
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
    userAgent: UA,
    acceptLanguage: 'en-US,en;q=0.9',
    platform: 'Win32',
    userAgentMetadata: {
      brands: [{ brand: 'Microsoft Edge', version: '158' }, { brand: 'Chromium', version: '158' }, { brand: 'Not?A_Brand', version: '99' }],
      fullVersionList: [{ brand: 'Microsoft Edge', version: '158.0.4370.45' }, { brand: 'Chromium', version: '158.0.4370.45' }, { brand: 'Not?A_Brand', version: '99.0.0.0' }],
      fullVersion: '158.0.4370.45', platform: 'Windows', platformVersion: '15.0.0', architecture: 'x86', model: '', mobile: false, bitness: '64', wow64: false
    }
  });
  await send('Page.addScriptToEvaluateOnNewDocument', {
    source: `Object.defineProperty(navigator,'webdriver',{get:()=>undefined});
             Object.defineProperty(navigator,'languages',{get:()=>['en-US','en']});
             Object.defineProperty(navigator,'plugins',{get:()=>[1,2,3,4,5]});`
  });
  await send('Page.navigate', { url: URL_ });

  let passed = false;
  const started = Date.now();
  while (Date.now() - started < 70000) {
    await new Promise(r => setTimeout(r, 3000));
    const r = await send('Runtime.evaluate', { expression: 'document.title', returnByValue: true });
    const title = r.result ? r.result.value : '';
    console.log('t=' + Math.round((Date.now() - started) / 1000) + 's title=' + title);
    if (title && !/just a moment|attendez|请稍候|un momento/i.test(title)) { passed = true; break; }
  }

  // 尝试点击页面中部常见的 turnstile 复选框位置
  if (!passed) {
    const box = await send('Runtime.evaluate', {
      expression: `(()=>{const el=[...document.querySelectorAll('input[type=checkbox],div,span')].find(e=>/verify|验证|human/i.test(e.innerText||''));if(!el)return null;const r=el.getBoundingClientRect();return JSON.stringify({x:r.x+r.width/2,y:r.y+r.height/2,tag:el.tagName,txt:(el.innerText||'').slice(0,40)});})()`,
      returnByValue: true
    });
    console.log('CANDIDATE', box.result && box.result.value);
  }

  await new Promise(r => setTimeout(r, 5000));
  const info = await send('Runtime.evaluate', {
    expression: `JSON.stringify({href:location.href,title:document.title,cookies:document.cookie,bodyText:(document.body?document.body.innerText:'').slice(0,2000)})`,
    returnByValue: true
  });
  const dom = await send('Runtime.evaluate', { expression: 'document.documentElement.outerHTML', returnByValue: true });
  const out = { target: URL_, at: new Date().toISOString(), passed, info: info.result ? info.result.value : null, requests: Array.from(reqMap.values()) };
  fs.writeFileSync(OUT + '.net.json', JSON.stringify(out, null, 2));
  if (dom.result && typeof dom.result.value === 'string') fs.writeFileSync(OUT + '.html', dom.result.value);
  console.log('SAVED', OUT, 'passed=' + passed, 'reqs=' + out.requests.length);
  console.log('INFO', out.info);
  for (const r of out.requests) console.log(r.status || '-', r.method, r.url.slice(0, 150));
  ws.close(); process.exit(0);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
