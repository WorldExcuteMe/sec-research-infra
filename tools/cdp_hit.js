// Minimal CDP driver: open a URL in headless Edge, auto-accept dialogs, report.
const http = require('http');
const fs = require('fs');

const PORT = process.argv[2];
let URL_ = process.argv[3];
if (URL_.startsWith('@')) URL_ = fs.readFileSync(URL_.slice(1), 'utf8').trim();
const WAIT = Number(process.argv[4] || 8000);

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
  const t = await req('PUT', '/json/new?' + encodeURIComponent(URL_));
  if (!t.webSocketDebuggerUrl) { console.log('NO TARGET', JSON.stringify(t).slice(0, 200)); process.exit(1); }
  console.log('TARGET', t.id);
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  let id = 0;
  const send = (method, params = {}) => ws.send(JSON.stringify({ id: ++id, method, params }));

  ws.addEventListener('open', () => {
    send('Page.enable');
    send('Runtime.enable');
    send('Page.navigate', { url: URL_ });
  });
  ws.addEventListener('message', ev => {
    const m = JSON.parse(ev.data);
    if (m.method === 'Page.javascriptDialogOpening') {
      console.log('DIALOG', m.params.type, JSON.stringify(m.params.message));
      send('Page.handleJavaScriptDialog', { accept: true });
    } else if (m.method === 'Runtime.consoleAPICalled') {
      console.log('CONSOLE', m.params.args.map(a => a.value ?? a.description).join(' '));
    } else if (m.method === 'Page.loadEventFired') {
      console.log('LOAD');
    } else if (m.method === 'Runtime.exceptionThrown') {
      console.log('EXC', (m.params.exceptionDetails.exception || {}).description || m.params.exceptionDetails.text);
    }
  });
  await new Promise(r => setTimeout(r, WAIT));
  ws.close();
  console.log('DONE');
})();
