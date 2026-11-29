// A server answering one request, asked by this same process over loopback.
const http = require('http');
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('hello from node ' + req.url);
});
server.listen(8080, '0.0.0.0', () => {
  console.log('node-probe: listening on 8080');
  http.get('http://127.0.0.1:8080/probe', (res) => {
    let body = '';
    res.on('data', (c) => (body += c));
    res.on('end', () => {
      console.log('node-probe: http ' + res.statusCode + ' ' + JSON.stringify(body));
      if (res.statusCode === 200 && body === 'hello from node /probe') console.log('node-probe: http OK');
      server.close();
    });
  }).on('error', (e) => { console.log('node-probe: http request failed: ' + e); process.exit(1); });
});
