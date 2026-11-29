// Bun.serve answering one request, asked by this same process over loopback.
const server = Bun.serve({ port: 8080, hostname: '0.0.0.0', fetch(req) { return new Response('hello from bun ' + new URL(req.url).pathname); } });
console.log('bun-probe: listening on ' + server.port);
try {
  const res = await fetch('http://127.0.0.1:8080/probe');
  const body = await res.text();
  console.log('bun-probe: http ' + res.status + ' ' + JSON.stringify(body));
  if (res.status === 200 && body === 'hello from bun /probe') console.log('bun-probe: http OK');
} catch (e) {
  console.log('bun-probe: http request failed: ' + e);
}
server.stop(true);
process.exit(0);
