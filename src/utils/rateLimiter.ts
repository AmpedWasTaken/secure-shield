import type { Request } from 'express';
import type { RateLimitInfo } from '../types';

export interface RateLimitConfig {
    windowMs: number;
    maxRequests: number;
    message?: string;
    maxClients?: number;
    keyGenerator?: (req: Request) => string;
    bruteForceProtection?: boolean;
    bruteForceThreshold?: number;
    bruteForceWindowMs?: number;
}
export type { RateLimitInfo };

export class RateLimiter {
    private readonly store = new Map<string, { count: number; reset: number }>();
    private readonly windowMs: number;
    private readonly maxRequests: number;
    private readonly maxClients: number;
    private readonly keyGenerator?: (req: Request) => string;
    private readonly timer: NodeJS.Timeout;

    constructor(options: Partial<RateLimitConfig> = {}) {
        this.windowMs = options.windowMs ?? 60000;
        this.maxRequests = options.maxRequests ?? 100;
        this.maxClients = options.maxClients ?? 10000;
        this.keyGenerator = options.keyGenerator;
        for (const n of [this.windowMs, this.maxRequests, this.maxClients]) {
            if (!Number.isSafeInteger(n) || n < 1) throw new RangeError('Invalid rate limit configuration');
        }
        this.timer = setInterval(() => this.cleanup(), Math.min(this.windowMs, 60000));
        this.timer.unref();
    }

    private cleanup(now = Date.now()): void {
        for (const [key, record] of this.store) if (now >= record.reset) this.store.delete(key);
    }

    getClientId(req: Request): string {
        const key = this.keyGenerator ? this.keyGenerator(req) : req.ip || req.socket?.remoteAddress || 'unknown';
        if (typeof key !== 'string' || !key || key.length > 512) throw new Error('Invalid rate limit key');
        return key;
    }

    consume(clientId: string): RateLimitInfo & { allowed: boolean } {
        if (typeof clientId !== 'string' || !clientId || clientId.length > 512) throw new Error('Invalid rate limit key');
        const now = Date.now();
        let record = this.store.get(clientId);
        if (!record || now >= record.reset) {
            if (!record && this.store.size >= this.maxClients) {
                this.cleanup(now);
                if (this.store.size >= this.maxClients) return { allowed: false, remaining: 0, reset: now + this.windowMs, limit: this.maxRequests };
            }
            record = { count: 0, reset: now + this.windowMs };
            this.store.set(clientId, record);
        }
        const allowed = record.count < this.maxRequests;
        if (allowed) record.count++;
        return { allowed, remaining: this.maxRequests - record.count, reset: record.reset, limit: this.maxRequests };
    }

    checkLimit(clientId: string): boolean {
        return this.consume(clientId).allowed;
    }

    async check(req: Request): Promise<RateLimitInfo> {
        const { remaining, reset, limit } = this.consume(this.getClientId(req));
        return { remaining, reset, limit };
    }

    getLimitInfo(clientId: string): RateLimitInfo {
        const now = Date.now();
        const record = this.store.get(clientId);
        if (!record || now >= record.reset) return { remaining: this.maxRequests, reset: now + this.windowMs, limit: this.maxRequests };
        return { remaining: this.maxRequests - record.count, reset: record.reset, limit: this.maxRequests };
    }

    destroy(): void {
        clearInterval(this.timer);
        this.store.clear();
    }
}
