const assert = require('node:assert/strict');
const path = require('node:path');
const { loadLibinjection, SecureShield } = require('../dist/index.js');
const engine = loadLibinjection(path.resolve(process.argv[2]));
assert.equal(engine.sqli('hello'), false);
assert.equal(engine.xss('hello'), false);
assert.equal(engine.xss('<script>alert(1)</script>'), true);
assert.equal(engine.sqli("' OR 1=1 -- "), true);
assert.throws(() => engine.sqli('a'.repeat(65537)));
const shield = new SecureShield({ mode: 'block', injectionEngine: engine, payloadProtection: false, rateLimit: false, securityHeaders: false });
const response = { statusCode: 0, status(code) { this.statusCode = code; return this; }, json() {} };
(async () => {
    let next = false;
    await shield.middleware()({ method: 'GET', url: '/', headers: {}, get: name => name === 'host' ? 'localhost' : undefined, query: { q: '<script>alert(1)</script>' }, params: {}, body: {} }, response, error => { if (error) throw error; next = true; });
    assert.equal(response.statusCode, 403);
    assert.equal(next, false);
    shield.close();
})().catch(error => { console.error(error); process.exitCode = 1; });
