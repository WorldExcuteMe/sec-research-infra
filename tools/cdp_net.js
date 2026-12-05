// cdp_net.js — 用已启动的 Edge/Chrome (--remote-debugging-port) 打开页面，
// 抓全部网络请求 + 最终 DOM，落盘成 JSON/HTML。
// 用法: node tools/cdp_net.js <port> <url> <waitMs> <outPrefix>
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2] || '9333';
const URL_ = process.argv[3];
const WAIT = Number(process.argv[4] || 12000);
const OUT = process.argv[5] || 'runs/mcsrranked/page';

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
  const sends = [];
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
      reqMap.set(p.requestId, {
        url: p.request.url, method: p.request.method, type: p.type,
        headers: p.request.headers, postData: p.request.postData || null,
        initiator: (p.initiator && (p.initiator.url || p.initiator.type)) || null
      });
    }
    if (m.method === 'Network.responseReceived') {
      const r = reqMap.get(m.params.requestId);
      if (r) {
        r.status = m.params.response.status;
        r.mimeType = m.params.response.mimeType;
        r.respHeaders = m.params.response.headers;
      }
    }
    if (m.method === 'Page.javascriptDialogOpening') {
      console.log('DIALOG', m.params.type, m.params.message);
      send('Page.handleJavaScriptDialog', { accept: true });
    }
  });

  await new Promise(res => ws.addEventListener('open', res));
  await send('Network.enable', { maxTotalBufferSize: 20000000 });
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Page.navigate', { url: URL_ });
  await new Promise(r => setTimeout(r, WAIT));

  const info = await send('Runtime.evaluate', {
    expression: `JSON.stringify({href:location.href,title:document.title,cookieLen:(document.cookie||'').length,htmlLen:document.documentElement.outerHTML.length,bodyText:(document.body?document.body.innerText:'').slice(0,1500)})`,
    returnByValue: true
  });
  const dom = await send('Runtime.evaluate', {
    expression: 'document.documentElement.outerHTML',
    returnByValue: true
  });

  const out = {
    target: URL_,
    at: new Date().toISOString(),
    info: info.result ? info.result.value : null,
    requests: Array.from(reqMap.values())
  };
  fs.writeFileSync(OUT + '.net.json', JSON.stringify(out, null, 2));
  if (dom.result && typeof dom.result.value === 'string') fs.writeFileSync(OUT + '.html', dom.result.value);
  console.log('SAVED', OUT + '.net.json', 'requests=' + out.requests.length);
  console.log('INFO', out.info);
  for (const r of out.requests) console.log(r.status || '-', r.method, r.url.slice(0, 160));
  ws.close();
  process.exit(0);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
