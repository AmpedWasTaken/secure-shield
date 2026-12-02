import type { Request, Response } from 'express';
import { SecureShield, RateLimiter, CryptoUtils } from '../index';

function request(overrides: Partial<Request> = {}): Request {
    return { method: 'GET', url: '/', ip: '192.0.2.1', headers: {},
        get: (name: string) => name === 'host' ? 'example.test' : undefined,
        ...overrides } as Request;
}
function response(): Response {
    return { setHeader: jest.fn(), removeHeader: jest.fn(), status: jest.fn().mockReturnThis(), json: jest.fn() } as unknown as Response;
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
    it('requires explicit keys and supports decrypting after restart', () => {
        expect(() => new CryptoUtils().encrypt('data')).toThrow();
        const secretKey = Buffer.alloc(32, 1);
        const encrypted = new CryptoUtils({ secretKey }).encrypt('data');
        expect(new CryptoUtils({ secretKey }).decrypt(encrypted)).toBe('data');
        expect(() => new CryptoUtils({ secretKey }).decrypt({ ...encrypted, authTag: encrypted.authTag.slice(0, 8) })).toThrow();
    });
});
