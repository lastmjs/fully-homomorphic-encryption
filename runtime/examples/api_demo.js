// Using the ergonomic API: a weighted score over encrypted features, computed by a keyless Server.
const { Client, Server } = require('../node-addon/index.js');
const client = new Client(), server = new Server();
const age = [34, 51, 29, 62, 45], income = [52, 88, 31, 120, 67], debt = [10, 40, 5, 20, 30];
const [A, I, D] = [age, income, debt].map((v) => client.encrypt(v));
// score_i = 2*income_i - 3*debt_i + age_i + 10   (one encrypted expression, evaluated without the key)
const score = server.shift(server.add(server.add(server.scale(I, 2), server.scale(D, -3)), A), 10);
const total = server.dot(I, D); // sum_i income_i * debt_i
console.log('scores  ', Array.from(client.decrypt(score)), ' plain', age.map((a, i) => 2 * income[i] - 3 * debt[i] + a + 10));
console.log('inc.debt', client.decrypt(total), ' plain', income.reduce((s, v, i) => s + v * debt[i], 0));
