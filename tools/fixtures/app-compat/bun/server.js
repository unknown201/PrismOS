// The tiny HTTP server of the measurements: answers every request until it is stopped.
const server = Bun.serve({ port: 8080, hostname: '0.0.0.0', fetch() { return new Response('hello from bun\n'); } });
console.log('bun-probe: serving on ' + server.port);
