// Run from the repository root after npm ci and npm run build.
// Local example only; do not expose this development server publicly.
const express = require('express');
const { secureShield } = require('../dist');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));

const protection = secureShield({
    profile: 'onboarding',
    onThreat: event => console.info('Security event:', event)
});
app.use(protection);

app.get('/health', (_req, res) => res.json({ ok: true }));
app.post('/messages', (_req, res) => res.status(204).end());

app.use((error, _req, res, next) => {
    if (res.headersSent) return next(error);
    const status = error.status === 413 ? 413 : error.status === 400 ? 400 : 500;
    res.status(status).json({ error: status === 413 ? 'PAYLOAD_TOO_LARGE' : status === 400 ? 'INVALID_REQUEST' : 'INTERNAL_ERROR' });
});

const server = app.listen(3000, '127.0.0.1', () => {
    console.info('Secure Shield example: http://127.0.0.1:3000/health');
});
function shutdown() {
    protection.close();
    server.close();
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
