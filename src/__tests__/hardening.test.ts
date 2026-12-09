import type { Request, Response } from 'express';
import { SecureShield, RateLimiter, CryptoUtils, secureShield } from '../index';

function request(overrides: Partial<Request> = {}): Request {
    return { method: 'GET', url: '/', ip: '192.0.2.1', headers: {},
        get: (name: string) => name === 'host' ? 'example.test' : undefined,
        ...overrides } as Request;
}
function response(): Response {
    return { setHeader: jest.fn(), hasHeader: jest.fn().mockReturnValue(false), removeHeader: jest.fn(), status: jest.fn().mockReturnThis(), json: jest.fn() } as unknown as Response;
}

describe('production hardening', () => {
    it('does not trust raw forwarded headers', () => {
        const limiter = new RateLimiter({ maxRequests: 1 });
        try {
            expect(limiter.getClientId(request({ headers: { 'x-forwarded-for': '203.0.113.1' } }))).toBe('192.0.2.1');
        } finally { limiter.destroy(); }
    });
    it('bounds client storage without evicting active counters', () => {
        const limiter = new RateLimiter({ maxClients: 1, maxRequests: 1 });
        try {
            expect(limiter.checkLimit('one')).toBe(true);
            expect(limiter.checkLimit('two')).toBe(false);
            expect(limiter.checkLimit('one')).toBe(false);
        } finally { limiter.destroy(); }
    });
    it('rejects invalid HTTP requests with the correct status', async () => {
        const shield = new SecureShield({ rateLimit: false });
        try {
            const res = response();
            const next = jest.fn();
            await shield.middleware()(request({ method: 'TRACE' }), res, next);
            expect(res.status).toHaveBeenCalledWith(405);
            expect(res.setHeader).toHaveBeenCalledWith('Allow', expect.stringContaining('GET'));
            expect(next).not.toHaveBeenCalled();
        } finally { shield.close(); }
    });
    it('supports monitoring without leaking raw input to observers', async () => {
        const onThreat = jest.fn();
        const shield = new SecureShield({ mode: 'monitor', rateLimit: false, onThreat });
        try {
            const res = response();
            const next = jest.fn();
            await shield.middleware()(request({ body: { message: '<script>example()</script>' } }), res, next);
            expect(next).toHaveBeenCalledWith();
            expect(res.status).not.toHaveBeenCalled();
            expect(onThreat).toHaveBeenCalledWith({ action: 'monitor', category: 'XSS', source: 'body' });
        } finally { shield.close(); }
    });
    it('rejects input outside the inspection budget', async () => {
        const shield = new SecureShield({ rateLimit: false, inspection: { maxDepth: 2 } });
        try {
            const res = response();
            await shield.middleware()(request({ body: { a: { b: { c: 'value' } } } }), res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(413);
        } finally { shield.close(); }
    });
    it('inspects query values and honors the disabled rate limit', async () => {
        const shield = new SecureShield({ rateLimit: false });
        try {
            const res = response();
            await shield.middleware()(request({ query: { q: '<script>example()</script>' } }), res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(403);
        } finally { shield.close(); }
    });
    it('exposes shutdown on the one-call middleware and reports request validation blocks', async () => {
        const onThreat = jest.fn();
        const middleware = secureShield({ rateLimit: false, onThreat });
        try {
            const res = response();
            const next = jest.fn();
            await middleware(request({ method: 'TRACE' }), res, next);
            expect(res.status).toHaveBeenCalledWith(405);
            expect(onThreat).toHaveBeenCalledWith({ action: 'block', category: 'METHOD_NOT_ALLOWED', source: 'request' });
            expect(next).not.toHaveBeenCalled();
        } finally { middleware.close(); }
    });
    it('reports rate limit blocks without emitting client identifiers', async () => {
        const onThreat = jest.fn();
        const middleware = secureShield({ rateLimit: { maxRequests: 1 }, onThreat });
        try {
            await middleware(request(), response(), jest.fn());
            const res = response();
            await middleware(request(), res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(429);
            expect(onThreat).toHaveBeenCalledWith({ action: 'block', category: 'RATE_LIMIT_EXCEEDED', source: 'request' });
        } finally { middleware.close(); }
    });
    it('reports inspection budget failures in monitor mode', async () => {
        const onThreat = jest.fn();
        const middleware = secureShield({ mode: 'monitor', rateLimit: false, inspection: { maxDepth: 2 }, onThreat });
        try {
            const res = response();
            await middleware(request({ body: { a: { b: { c: 'value' } } } }), res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(413);
            expect(onThreat).toHaveBeenCalledWith({ action: 'block', category: 'INSPECTION_LIMIT_EXCEEDED', source: 'request' });
        } finally { middleware.close(); }
    });
    it('isolates rejected asynchronous event callbacks from requests', async () => {
        const onThreat = jest.fn(async () => { throw new Error('observer offline'); });
        const middleware = secureShield({ rateLimit: false, onThreat });
        try {
            const res = response();
            const next = jest.fn();
            await middleware(request({ method: 'TRACE' }), res, next);
            expect(res.status).toHaveBeenCalledWith(405);
            expect(next).not.toHaveBeenCalled();
            expect(onThreat).toHaveBeenCalledTimes(1);
        } finally { middleware.close(); }
    });
    it('offers an explicit onboarding profile without changing legacy defaults', async () => {
        const onboarding = secureShield({ profile: 'onboarding', rateLimit: false });
        const legacy = secureShield({ rateLimit: false });
        const enforce = secureShield({ profile: 'enforce', rateLimit: false });
        try {
            const res = response();
            await onboarding(request(), res, jest.fn());
            expect(res.setHeader).toHaveBeenCalledWith('Content-Security-Policy-Report-Only', expect.any(String));
            expect(res.setHeader).not.toHaveBeenCalledWith('Content-Security-Policy', expect.any(String));
            expect(onboarding.diagnostics()).toMatchObject({ profile: 'onboarding', mode: 'monitor', csp: 'report-only' });
            expect(legacy.diagnostics()).toMatchObject({ profile: 'legacy', mode: 'block', csp: 'enforce' });
            expect(enforce.diagnostics()).toMatchObject({ profile: 'enforce', mode: 'block', csp: 'enforce' });
            expect(() => secureShield({ profile: 'onboarding', mode: 'block' })).toThrow('Security profile conflicts with mode');
        } finally { onboarding.close(); legacy.close(); enforce.close(); }
    });
    it('preserves application-owned security headers during onboarding', async () => {
        const shield = secureShield({ profile: 'onboarding', rateLimit: false });
        try {
            const res = response();
            (res.hasHeader as jest.Mock).mockImplementation((name: string) => ['X-Frame-Options', 'Content-Security-Policy-Report-Only'].includes(name));
            const next = jest.fn();
            await shield(request(), res, next);
            expect(res.setHeader).not.toHaveBeenCalledWith('X-Frame-Options', expect.anything());
            expect(res.setHeader).not.toHaveBeenCalledWith('Content-Security-Policy-Report-Only', expect.anything());
            expect(res.setHeader).toHaveBeenCalledWith('X-Content-Type-Options', 'nosniff');
            expect(res.removeHeader).toHaveBeenCalledWith('X-Powered-By');
            expect(next).toHaveBeenCalledWith();
        } finally { shield.close(); }
    });
    it('keeps enforce profile header behavior unless explicitly configured', async () => {
        const shield = secureShield({ profile: 'enforce', rateLimit: false });
        try {
            const res = response();
            (res.hasHeader as jest.Mock).mockReturnValue(true);
            await shield(request(), res, jest.fn());
            expect(res.setHeader).toHaveBeenCalledWith('Content-Security-Policy', expect.any(String));
        } finally { shield.close(); }
    });
    it('validates static header values before accepting requests', () => {
        expect(() => secureShield({ securityHeaders: { referrerPolicy: 'invalid\nvalue' } })).toThrow();
    });
    it('honors explicitly configured headers in the onboarding profile', () => {
        const shield = secureShield({ profile: 'onboarding', rateLimit: false, securityHeaders: { contentSecurityPolicy: true } });
        try {
            expect(shield.diagnostics().csp).toBe('enforce');
        } finally { shield.close(); }
    });
    it('provides independent, privacy-minimal diagnostic snapshots', async () => {
        const shield = secureShield({ profile: 'onboarding', rateLimit: false, onThreat: () => { throw new Error('private observer error'); } });
        try {
            await shield(request({ body: { message: 'private-value' } }), response(), jest.fn());
            await shield(request({ method: 'TRACE' }), response(), jest.fn());
            const snapshot = shield.diagnostics();
            expect(snapshot.counters).toEqual({ inspected: 2, passed: 1, blocked: 1, observedMatches: 0, errors: 0, observerErrors: 1 });
            expect(snapshot.controls.rateLimit).toBe(false);
            expect(JSON.stringify(snapshot)).not.toContain('private');
            snapshot.counters.blocked = 99;
            snapshot.inspection.maxNodes = 1;
            expect(shield.diagnostics().counters.blocked).toBe(1);
            expect(shield.diagnostics().inspection.maxNodes).not.toBe(1);
        } finally { shield.close(); }
    });
    it('reports disabled protection accurately without counting bypassed requests', async () => {
        const shield = secureShield({ enabled: false });
        try {
            await shield(request(), response(), jest.fn());
            expect(shield.diagnostics()).toMatchObject({ enabled: false, csp: 'off', controls: { sql: false, xss: false, noSql: false, payload: false, rateLimit: false, securityHeaders: false }, counters: { inspected: 0 } });
        } finally { shield.close(); }
    });
    it('shares detector decisions between assessment and middleware without telemetry side effects', async () => {
        const onThreat = jest.fn();
        const shield = secureShield({
            profile: 'enforce', rateLimit: false, onThreat,
            injectionEngine: { sqli: value => value === 'test-detection-marker', xss: () => false }
        });
        try {
            const req = request({ body: { message: 'test-detection-marker' } });
            const assessment = shield.assessRequest(req);
            expect(assessment).toEqual({ allowed: false, status: 403, events: [{ action: 'block', category: 'SQL_INJECTION', source: 'body' }] });
            expect(shield.diagnostics().counters.inspected).toBe(0);
            expect(onThreat).not.toHaveBeenCalled();
            const res = response();
            await shield(req, res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(assessment.status);
            expect(onThreat).toHaveBeenCalledWith(assessment.events[0]);
        } finally { shield.close(); }
    });
    it('deduplicates monitored findings within a single request but not across requests', async () => {
        const onThreat = jest.fn();
        const shield = secureShield({
            profile: 'onboarding', rateLimit: false, onThreat,
            injectionEngine: { sqli: value => value === 'test-detection-marker', xss: () => false }
        });
        try {
            const req = request({ body: { a: 'test-detection-marker', b: 'test-detection-marker' }, query: { c: 'test-detection-marker' } });
            const result = shield.assessRequest(req);
            expect(result.allowed).toBe(true);
            expect(result.events).toHaveLength(2);
            expect(result.events.map(event => event.source).sort()).toEqual(['body', 'query']);
            await shield(req, response(), jest.fn());
            await shield(req, response(), jest.fn());
            expect(onThreat).toHaveBeenCalledTimes(4);
            expect(shield.diagnostics().counters.observedMatches).toBe(4);
        } finally { shield.close(); }
    });
    it('reports structural assessment failures even in onboarding mode', () => {
        const shield = secureShield({ profile: 'onboarding', rateLimit: false });
        try {
            expect(shield.assessRequest(request({ method: 'TRACE' }))).toEqual({
                allowed: false, status: 405, events: [{ action: 'block', category: 'METHOD_NOT_ALLOWED', source: 'request' }]
            });
            expect(shield.diagnostics().counters.blocked).toBe(0);
        } finally { shield.close(); }
    });
    it('supports a one-option monitor and records policy blocks consistently', async () => {
        const shield = secureShield({ monitor: true, rateLimit: { maxRequests: 1 } });
        try {
            expect(shield.monitor).toBeDefined();
            await shield(request(), response(), jest.fn());
            const res = response();
            await shield(request(), res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(429);
            expect(shield.monitor?.snapshot().totals).toEqual({ allowed: 1, blocked: 1, error: 0, findings: 0 });
            expect(shield.monitor?.snapshot().policyCategories.RATE_LIMIT_EXCEEDED).toBe(1);
            expect(shield.diagnostics().counters.blocked).toBe(1);
        } finally { shield.close(); }
    });
    it('bounds pending observer deliveries without changing enforcement', async () => {
        let finish!: () => void;
        const pending = new Promise<void>(resolve => { finish = resolve; });
        const onThreat = jest.fn(() => pending);
        const shield = secureShield({ rateLimit: false, onThreat, observerMaxPending: 2 });
        try {
            for (let i = 0; i < 5; i++) {
                const res = response();
                await shield(request({ method: 'TRACE' }), res, jest.fn());
                expect(res.status).toHaveBeenCalledWith(405);
            }
            expect(onThreat).toHaveBeenCalledTimes(2);
            expect(shield.diagnostics().observer).toEqual({ pending: 2, capacity: 2, suppressed: 3 });
            expect(shield.diagnostics().counters.blocked).toBe(5);
            finish();
            await pending;
            expect(shield.diagnostics().observer.pending).toBe(0);
            await shield(request({ method: 'TRACE' }), response(), jest.fn());
            expect(onThreat).toHaveBeenCalledTimes(3);
        } finally { finish(); shield.close(); }
    });
    it('validates observer capacity at construction', () => {
        for (const observerMaxPending of [0, -1, 257, 1.5, NaN]) {
            expect(() => secureShield({ observerMaxPending })).toThrow('Invalid observerMaxPending');
        }
    });
    it('keeps observer payloads separate from policy decisions', async () => {
        const shield = secureShield({
            rateLimit: false,
            injectionEngine: { sqli: value => value === 'test-detection-marker', xss: () => false },
            onThreat: event => { Object.assign(event, { category: 'observer-local-value' }); }
        });
        try {
            const req = request({ body: { message: 'test-detection-marker' } });
            const res = response();
            await shield(req, res, jest.fn());
            expect(res.status).toHaveBeenCalledWith(403);
            expect(shield.assessRequest(req).events[0].category).toBe('SQL_INJECTION');
        } finally { shield.close(); shield.close(); }
    });
    it('requires explicit keys and supports decrypting after restart', () => {
        expect(() => new CryptoUtils().encrypt('data')).toThrow();
        const secretKey = Buffer.alloc(32, 1);
        const encrypted = new CryptoUtils({ secretKey }).encrypt('data');
        expect(new CryptoUtils({ secretKey }).decrypt(encrypted)).toBe('data');
        expect(() => new CryptoUtils({ secretKey }).decrypt({ ...encrypted, authTag: encrypted.authTag.slice(0, 8) })).toThrow();
    });
});
