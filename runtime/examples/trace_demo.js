// Write ordinary-looking JS over encrypted vectors; the tracer checks degree and runs it keylessly.
const { Client, Server } = require('../node-addon/index.js');
const { compile } = require('../node-addon/trace.js');
const client = new Client(), server = new Server();
const xs = [3, 1, 4, 1, 5, 9, 2, 6], ys = [2, 7, 1, 8, 2, 8, 1, 8];
const [X, Y] = [xs, ys].map((v) => client.encrypt(v));

const variancePart = compile((x) => x.mul(x).sum(), { maxDegree: 3 });                       // sum x^2
const poly = compile((x, y) => x.mul(y).add(x.scale(3)).shift(1), { maxDegree: 3 });          // x*y + 3x + 1
const cubic = compile((x, y) => x.mul(x).mul(y).add(y.affine(2, -5)), { maxDegree: 3 });      // x^2 y + 2y - 5
console.log('sum x^2      ', client.decrypt(variancePart.run(server, X)), ' plain', xs.reduce((s, v) => s + v * v, 0));
console.log('x*y + 3x + 1 ', Array.from(client.decrypt(poly.run(server, X, Y))), ' plain', xs.map((x, i) => x * ys[i] + 3 * x + 1));
console.log('x^2 y + 2y-5 ', Array.from(client.decrypt(cubic.run(server, X, Y))), ' plain', xs.map((x, i) => x * x * ys[i] + 2 * ys[i] - 5), ` (degree ${cubic.degree})`);
try { compile((x) => x.mul(x).mul(x).mul(x), { maxDegree: 3 }); } catch (e) { console.log('rejected:', e.message); }
