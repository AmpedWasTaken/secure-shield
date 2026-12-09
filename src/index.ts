import type { Request, Response, NextFunction } from 'express';
import { InjectionEngine, inspectInjection } from './engines/injection';
import { SecurityMonitor } from './monitor/securityMonitor';
import { XSSDetector } from './detectors/xss';
import { SQLInjectionDetector } from './detectors/sqlInjection';
import { NoSQLInjectionDetector } from './detectors/noSqlInjection';
import { PayloadDetector } from './detectors/payloadDetector';
import { RateLimiter, RateLimitConfig } from './utils/rateLimiter';
import Logger from './utils/logger';
import { SecurityHeaders, SecurityHeadersOptions } from './utils/securityHeaders';
import { RequestValidator, RequestValidatorOptions } from './utils/requestValidator';
import { InputSanitizer, DefaultInputSanitizer } from './utils/inputSanitizer';
import { ConfigManager } from './utils/configManager';
import { CryptoUtils, CryptoOptions } from './utils/cryptoUtils';
import { collectFields, defaultLimits, InspectionLimits } from './utils/requestInput';
import type { EncryptedData, LogOptions, XSSOptions, SQLOptions, NoSQLOptions, PayloadOptions } from './types';

export interface RequestHandler {
    (req: Request, res: Response, next: NextFunction): Promise<void> | void;
}

export interface SecurityEvent {
    action: 'block' | 'monitor';
    category: string;
    source: string;
}

export interface ShieldOptions {
    enabled?: boolean;
    mode?: 'block' | 'monitor';
    sqlProtection?: boolean;
    /** Optional parser-based engine; replaces SQLi/XSS heuristics when configured. */
    injectionEngine?: InjectionEngine;
    xssProtection?: boolean;
    noSqlProtection?: boolean;
    payloadProtection?: boolean;
    xssOptions?: XSSOptions;
    sqlOptions?: SQLOptions;
    noSqlOptions?: NoSQLOptions;
    payloadOptions?: PayloadOptions;
    rateLimit?: false | (Partial<RateLimitConfig> & { enabled?: boolean });
    rateLimiting?: Partial<RateLimitConfig>;
    securityHeaders?: false | (SecurityHeadersOptions & { enabled?: boolean });
    requestValidation?: RequestValidatorOptions;
    inspection?: Partial<InspectionLimits>;
    logging?: LogOptions;
    crypto?: CryptoOptions;
    onThreat?: (event: SecurityEvent) => void;
    monitor?: SecurityMonitor;
}

export class SecureShield {
    private readonly rateLimiter?: RateLimiter;
    private readonly logger: Logger;
    private readonly headers?: SecurityHeaders;
    private readonly validator: RequestValidator;
    private readonly sanitizer = new DefaultInputSanitizer();
    private readonly crypto: CryptoUtils;
    private readonly xss: XSSDetector;
    private readonly sql: SQLInjectionDetector;
    private readonly nosql: NoSQLInjectionDetector;
    private readonly payload: PayloadDetector;
    private readonly limits: InspectionLimits;
    private readonly config: Readonly<ShieldOptions>;

    constructor(config: ShieldOptions = {}) {
        if (config.mode !== undefined && config.mode !== 'block' && config.mode !== 'monitor') throw new Error('Invalid security mode');
        this.config = { ...config };
        this.limits = { ...defaultLimits, ...config.inspection };
        for (const value of Object.values(this.limits)) {
            if (!Number.isSafeInteger(value) || value < 1) throw new RangeError('Invalid inspection limit');
        }
        this.xss = new XSSDetector(config.xssOptions);
        this.sql = new SQLInjectionDetector({ maxLength: this.limits.maxFieldBytes, ...config.sqlOptions });
        this.nosql = new NoSQLInjectionDetector(config.noSqlOptions);
        this.payload = new PayloadDetector(config.payloadOptions);
        this.validator = new RequestValidator(config.requestValidation);
        this.crypto = new CryptoUtils(config.crypto);
        const headers = config.securityHeaders;
        if (headers !== false && headers?.enabled !== false) this.headers = new SecurityHeaders(headers);
        const rate = config.rateLimit ?? config.rateLimiting;
        if (rate !== false && (rate as { enabled?: boolean } | undefined)?.enabled !== false) this.rateLimiter = new RateLimiter(rate);
        this.logger = new Logger({ enabled: false, ...config.logging });
    }

    private report(event: SecurityEvent): void {
        try { this.config.monitor?.recordThreat(event); } catch { /* telemetry is best effort */ }
        try { this.logger.warn('Security event', { ...event }); } catch { /* logging is best effort */ }
        try { this.config.onThreat?.(event); } catch { /* observer must not control requests */ }
    }

    middleware(): RequestHandler {
        return async (req, res, next) => {
            if (this.config.enabled === false) { next(); return; }
            const record = (outcome: 'allowed' | 'blocked' | 'error') => {
                try { this.config.monitor?.recordDecision(outcome); } catch { /* telemetry is best effort */ }
            };
            try {
                this.headers?.middleware()(req, res, () => undefined);
                const rate = this.rateLimiter?.consume(this.rateLimiter.getClientId(req));
                if (rate && !rate.allowed) {
                    res.setHeader('Retry-After', String(Math.max(1, Math.ceil((rate.reset - Date.now()) / 1000))));
                    record('blocked');
                    res.status(429).json({ error: 'TOO_MANY_REQUESTS' });
                    return;
                }
                const failure = this.validator.validate(req);
                if (failure) {
                    if (failure.allow) res.setHeader('Allow', failure.allow);
                    record('blocked');
                    res.status(failure.status).json({ error: failure.code }); return;
                }
                const fields = collectFields(req, this.limits);
                if (!fields) { record('blocked'); res.status(413).json({ error: 'INSPECTION_LIMIT_EXCEEDED' }); return; }
                for (const field of fields) {
                    if (field.key && ['__proto__', 'constructor', 'prototype'].includes(field.value)) {
                        this.report({ action: 'block', category: 'UNSAFE_OBJECT_KEY', source: field.source });
                        record('blocked');
                        res.status(400).json({ error: 'INVALID_REQUEST' });
                        return;
                    }
                    const category = field.key && this.config.noSqlProtection !== false && /^\$[a-z]+$/i.test(field.value) ? 'NOSQL_INJECTION'
                        : this.config.xssProtection !== false && (this.config.injectionEngine ? inspectInjection(this.config.injectionEngine, 'xss', field.value) : this.xss.detect(field.value).length) ? 'XSS'
                        : this.config.sqlProtection !== false && (this.config.injectionEngine ? inspectInjection(this.config.injectionEngine, 'sqli', field.value) : this.sql.detect(field.value).length) ? 'SQL_INJECTION'
                        : !field.key && this.config.noSqlProtection !== false && this.nosql.detect(field.value).length ? 'NOSQL_INJECTION'
                        : this.config.payloadProtection !== false && this.payload.detect(field.value).length ? 'MALICIOUS_PAYLOAD'
                        : undefined;
                    if (category) {
                        const action = this.config.mode === 'monitor' ? 'monitor' : 'block';
                        this.report({ action, category, source: field.source });
                        if (action === 'block') { record('blocked'); res.status(403).json({ error: 'SECURITY_THREAT_DETECTED' }); return; }
                    }
                }
            } catch (error) {
                record('error');
                next(error);
                return;
            }
            record('allowed');
            next();
        };
    }

    sanitizeInput(input: string | number | boolean | Record<string, unknown>): string { return this.sanitizer.sanitize(input); }
    validateInput(input: string | number | boolean | Record<string, unknown>): boolean { return this.sanitizer.validate(input); }
    encrypt(data: string | Record<string, unknown>): EncryptedData { return this.crypto.encrypt(data); }
    decrypt(data: EncryptedData): string { return this.crypto.decrypt(data); }
    async checkRequest(req: Request): Promise<boolean> { return !this.validator.validate(req) && !!collectFields(req, this.limits); }
    close(): void { this.rateLimiter?.destroy(); this.logger.close(); }
}

export function secureShield(options?: ShieldOptions): RequestHandler {
    return new SecureShield(options).middleware();
}

export {
    XSSDetector, SQLInjectionDetector, NoSQLInjectionDetector, PayloadDetector,
    RateLimiter, Logger, SecurityHeaders, RequestValidator, InputSanitizer,
    ConfigManager, CryptoUtils
};
export { loadLibinjection } from './engines/injection';
export type { InjectionEngine } from './engines/injection';
export type { InspectionLimits, RateLimitConfig, RequestValidatorOptions, SecurityHeadersOptions };

export { SafeDatabase } from './runtime/database';
export type { SqlValue, Statement } from './runtime/database';

export { SecurityMonitor } from './monitor/securityMonitor';
export type { MonitorOptions, MonitorAlert, MonitorEvent } from './monitor/securityMonitor';
