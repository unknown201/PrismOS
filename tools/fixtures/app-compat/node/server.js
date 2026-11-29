// The tiny HTTP server of the measurements: answers every request until it is stopped.
const http = require('http');
http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('hello from node\n');
}).listen(8080, '0.0.0.0', () => console.log('node-probe: serving on 8080'));
