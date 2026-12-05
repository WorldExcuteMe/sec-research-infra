// Open a URL in headless Edge via CDP, then evaluate an expression from a file.
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2];
let URL_ = process.argv[3];
if (URL_.startsWith('@')) URL_ = fs.readFileSync(URL_.slice(1), 'utf8').trim();
const EXPR = fs.readFileSync(process.argv[4], 'utf8');
const WAIT = Number(process.argv[5] || 5000);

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
  const t = await req('PUT', '/json/new?' + encodeURIComponent('about:blank'));
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  let id = 0;
  let evalId = -1;
  const send = (method, params = {}) => { const n = ++id; ws.send(JSON.stringify({ id: n, method, params })); return n; };
  const finished = new Promise(res => {
    ws.addEventListener('message', ev => {
      const m = JSON.parse(ev.data);
      if (m.method === 'Page.javascriptDialogOpening') {
        console.log('DIALOG', m.params.type, JSON.stringify(m.params.message));
        send('Page.handleJavaScriptDialog', { accept: true });
      }
      if (m.id === evalId) {
        const r = m.result || {};
        let v;
        if (r.result) v = r.result.value;
        else if (r.exceptionDetails) v = 'EXC ' + ((r.exceptionDetails.exception || {}).description || r.exceptionDetails.text || '');
        else v = JSON.stringify(r);
        console.log('RESULT', String(v).slice(0, 2000));
        res();
      }
    });
  });
  ws.addEventListener('open', async () => {
    send('Page.enable');
    send('Runtime.enable');
    send('Page.navigate', { url: URL_ });
    await new Promise(r => setTimeout(r, WAIT));
    evalId = send('Runtime.evaluate', { expression: EXPR, returnByValue: true, awaitPromise: true });
  });
  await Promise.race([finished, new Promise(r => setTimeout(r, WAIT + 15000))]);
  ws.close();
  process.exit(0);
})();
