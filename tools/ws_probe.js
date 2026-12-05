// ws_probe.js — 对 socket.io (Engine.IO v4) 端点做无凭据握手探测
// 用法: node tools/ws_probe.js <url> [authJson]
const URL_ = process.argv[2] || 'wss://mcsrranked.com/socket.io/?EIO=4&transport=websocket';
const AUTH = process.argv[3] || '';

const ws = new WebSocket(URL_);
const t0 = Date.now();
const log = (tag, msg) => console.log(`[${String(Date.now() - t0).padStart(5)}ms] ${tag} ${msg}`);

ws.addEventListener('open', () => {
  log('OPEN', 'handshake started');
});
ws.addEventListener('message', ev => {
  const d = String(ev.data);
  log('RECV', d.slice(0, 400));
  if (d.startsWith('0')) {
    // Engine.IO open → 连接 namespace
    const payload = AUTH ? '40' + AUTH : '40';
    log('SEND', payload.slice(0, 300));
    ws.send(payload);
  } else if (d === '2') {
    ws.send('3');
    log('SEND', '3 (pong)');
  }
});
ws.addEventListener('error', e => log('ERROR', String(e.message || e.type)));
ws.addEventListener('close', e => log('CLOSE', `code=${e.code} reason=${e.reason}`));

setTimeout(() => { log('DONE', 'closing'); ws.close(); process.exit(0); }, 12000);
