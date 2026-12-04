// The tiny HTTP server of the measurements: answers every request until it is stopped.
const http = require('http');
http.createServer((req, res) => {
  // /interfaces: what os.networkInterfaces() says, and the address this request came in on.
  if (req.url === '/interfaces') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ local: req.socket.localAddress, interfaces: require('os').networkInterfaces() }));
  }
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('hello from node\n');
}).listen(8080, '0.0.0.0', () => console.log('node-probe: serving on 8080'));
