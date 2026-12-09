import type { Request, Response, NextFunction, ErrorRequestHandler } from 'express';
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
import { collectFields, defaultLimits, InspectionLimits, InputField } from './utils/requestInput';
import type { EncryptedData, LogOptions, XSSOptions, SQLOptions, NoSQLOptions, PayloadOptions } from './types';

export interface RequestHandler {
    (req: Request, res: Response, next: NextFunction): Promise<void> | void;
}

export interface ManagedRequestHandler extends RequestHandler {
    close(): void;
    diagnostics(): ShieldDiagnostics;
    assessRequest(req: Request): RequestAssessment;
    readonly monitor?: SecurityMonitor;
    errorHandler(): ErrorRequestHandler;
}

export interface SecurityEvent {
    action: 'block' | 'monitor';
    category: string;
    source: string;
}

/** Read-only assessment of parsed inputs; excludes stateful controls such as rate limiting. */
export interface RequestAssessment {
    allowed: boolean;
    status?: number;
    events: SecurityEvent[];
}

export type ShieldProfile = 'onboarding' | 'enforce';

export interface ShieldDiagnostics {
    schemaVersion: 1;
    profile: ShieldProfile | 'legacy';
    enabled: boolean;
    mode: 'monitor' | 'block';
    runtime: string;
    detector: 'heuristic' | 'custom';
    csp: 'off' | 'report-only' | 'enforce';
    controls: { sql: boolean; xss: boolean; noSql: boolean; payload: boolean; rateLimit: boolean; securityHeaders: boolean };
    inspection: InspectionLimits;
    observer: { pending: number; capacity: number; suppressed: number };
    counters: { inspected: number; passed: number; blocked: number; observedMatches: number; errors: number; observerErrors: number };
}

export interface ShieldOptions {
    /** Optional staged rollout profile. Existing defaults are unchanged when omitted. */
    profile?: ShieldProfile;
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
    onThreat?: (event: SecurityEvent) => void | Promise<void>;
    /** Maximum simultaneous observer deliveries; excess notifications are counted and skipped. */
    observerMaxPending?: number;
    /** Enable a default local monitor or supply an explicitly configured instance. */
    monitor?: boolean | SecurityMonitor;
}

export class SecureShield {
    readonly monitor?: SecurityMonitor;
    private readonly rateLimiter?: RateLimiter;
    private readonly logger: Logger;
    private readonly headers?: SecurityHeaders;
    private readonly csp: ShieldDiagnostics['csp'];
    private readonly validator: RequestValidator;
    private readonly sanitizer = new DefaultInputSanitizer();
    private readonly crypto: CryptoUtils;
    private readonly xss: XSSDetector;
    private readonly sql: SQLInjectionDetector;
    private readonly nosql: NoSQLInjectionDetector;
    private readonly payload: PayloadDetector;
    private readonly limits: InspectionLimits;
    private readonly config: Readonly<ShieldOptions>;
    private readonly observerCapacity: number;
    private observerPending = 0;
    private observerSuppressed = 0;
    private closed = false;
    private readonly counters: ShieldDiagnostics['counters'] = { inspected: 0, passed: 0, blocked: 0, observedMatches: 0, errors: 0, observerErrors: 0 };

    constructor(config: ShieldOptions = {}) {
        if (config.mode !== undefined && config.mode !== 'block' && config.mode !== 'monitor') throw new Error('Invalid security mode');
        if (config.profile !== undefined && config.profile !== 'onboarding' && config.profile !== 'enforce') throw new Error('Invalid security profile');
        const profileMode = config.profile === 'onboarding' ? 'monitor' : config.profile === 'enforce' ? 'block' : undefined;
        if (profileMode && config.mode && profileMode !== config.mode) throw new Error('Security profile conflicts with mode');
        this.observerCapacity = config.observerMaxPending ?? 32;
        if (!Number.isSafeInteger(this.observerCapacity) || this.observerCapacity < 1 || this.observerCapacity > 256) throw new RangeError('Invalid observerMaxPending');
        this.config = { ...config, mode: config.mode ?? profileMode ?? 'block' };
        this.monitor = config.monitor === true ? new SecurityMonitor() : config.monitor || undefined;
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
        const headers: ShieldOptions['securityHeaders'] = config.profile === 'onboarding' && config.securityHeaders === undefined
            ? { cspReportOnly: true, preserveExisting: true }
            : config.securityHeaders;
        if (headers !== false && headers?.enabled !== false) this.headers = new SecurityHeaders(headers);
        this.csp = !this.headers || headers === false || headers?.contentSecurityPolicy === false ? 'off' : headers?.cspReportOnly ? 'report-only' : 'enforce';
        const rate = config.rateLimit ?? config.rateLimiting;
        if (rate !== false && (rate as { enabled?: boolean } | undefined)?.enabled !== false) this.rateLimiter = new RateLimiter(rate);
        this.logger = new Logger({ enabled: false, ...config.logging });
    }

    private increment(key: keyof ShieldDiagnostics['counters']): void {
        this.counters[key] = Math.min(Number.MAX_SAFE_INTEGER, this.counters[key] + 1);
    }

    /** Local, bounded snapshot; contains no request values, identities, or secrets. */
    diagnostics(): ShieldDiagnostics {
        const enabled = this.config.enabled !== false;
        return {
            schemaVersion: 1,
            profile: this.config.profile ?? 'legacy',
            enabled,
            mode: this.config.mode ?? 'block',
            runtime: process.version,
            detector: this.config.injectionEngine ? 'custom' : 'heuristic',
            csp: enabled ? this.csp : 'off',
            controls: {
                sql: enabled && this.config.sqlProtection !== false,
                xss: enabled && this.config.xssProtection !== false,
                noSql: enabled && this.config.noSqlProtection !== false,
                payload: enabled && this.config.payloadProtection !== false,
                rateLimit: enabled && !!this.rateLimiter,
                securityHeaders: enabled && !!this.headers
            },
            inspection: { ...this.limits },
            observer: { pending: this.observerPending, capacity: this.observerCapacity, suppressed: this.observerSuppressed },
            counters: { ...this.counters }
        };
    }

    private report(event: SecurityEvent): void {
        this.increment(event.action === 'block' ? 'blocked' : 'observedMatches');
        try {
            if (event.source === 'request') this.monitor?.recordPolicy(event);
            else this.monitor?.recordThreat(event);
        } catch { /* telemetry is best effort */ }
        if (event.action === 'block') this.recordDecision('blocked');
        try { this.logger.warn('Security event', { ...event }); } catch { /* logging is best effort */ }
        this.deliverObserver(event);
    }

    private deliverObserver(event: SecurityEvent): void {
        const observer = this.config.onThreat;
        if (!observer || this.closed) return;
        if (this.observerPending >= this.observerCapacity) {
            this.observerSuppressed = Math.min(Number.MAX_SAFE_INTEGER, this.observerSuppressed + 1);
            return;
        }
        this.observerPending++;
        try {
            const pending = observer({ ...event });
            if (pending) {
                void Promise.resolve(pending).then(
                    () => { this.observerPending--; },
                    () => { this.observerPending--; this.increment('observerErrors'); }
                );
            } else {
                this.observerPending--;
            }
        } catch {
            this.observerPending--;
            this.increment('observerErrors');
        }
    }

    private recordDecision(outcome: 'allowed' | 'blocked' | 'error'): void {
        try { this.monitor?.recordDecision(outcome); } catch { /* telemetry is best effort */ }
    }

    private classifyField(field: InputField): string | undefined {
        return field.key && this.config.noSqlProtection !== false && /^\$[a-z]+$/i.test(field.value) ? 'NOSQL_INJECTION'
            : this.config.xssProtection !== false && (this.config.injectionEngine ? inspectInjection(this.config.injectionEngine, 'xss', field.value) : this.xss.detect(field.value).length) ? 'XSS'
            : this.config.sqlProtection !== false && (this.config.injectionEngine ? inspectInjection(this.config.injectionEngine, 'sqli', field.value) : this.sql.detect(field.value).length) ? 'SQL_INJECTION'
            : !field.key && this.config.noSqlProtection !== false && this.nosql.detect(field.value).length ? 'NOSQL_INJECTION'
            : this.config.payloadProtection !== false && this.payload.detect(field.value).length ? 'MALICIOUS_PAYLOAD'
            : undefined;
    }

    /** Single inspection pipeline for middleware and side-effect-free assessment. */
    private *inspectFields(fields: InputField[]): Iterable<SecurityEvent> {
        const reported = new Set<string>();
        for (const field of fields) {
            if (field.key && ['__proto__', 'constructor', 'prototype'].includes(field.value)) {
                yield { action: 'block', category: 'UNSAFE_OBJECT_KEY', source: field.source };
                return;
            }
            const category = this.classifyField(field);
            if (!category) continue;
            const action = this.config.mode === 'monitor' ? 'monitor' : 'block';
            const key = category + ':' + field.source;
            if (reported.has(key)) continue;
            reported.add(key);
            yield { action, category, source: field.source };
            if (action === 'block') return;
        }
    }

    /** Does not alter headers, counters, rate-limit state or observers. Detector errors propagate. */
    assessRequest(req: Request): RequestAssessment {
        if (this.config.enabled === false) return { allowed: true, events: [] };
        const failure = this.validator.validate(req);
        if (failure) return { allowed: false, status: failure.status, events: [{ action: 'block', category: failure.code, source: 'request' }] };
        const fields = collectFields(req, this.limits);
        if (!fields) return { allowed: false, status: 413, events: [{ action: 'block', category: 'INSPECTION_LIMIT_EXCEEDED', source: 'request' }] };
        const events = Array.from(this.inspectFields(fields));
        const blocked = events.find(event => event.action === 'block');
        return blocked
            ? { allowed: false, status: blocked.category === 'UNSAFE_OBJECT_KEY' ? 400 : 403, events }
            : { allowed: true, events };
    }

    middleware(): RequestHandler {
        return async (req, res, next) => {
            if (this.config.enabled === false) { next(); return; }
            this.increment('inspected');
            try {
                this.headers?.middleware()(req, res, () => undefined);
                const rate = this.rateLimiter?.consume(this.rateLimiter.getClientId(req));
                if (rate && !rate.allowed) {
                    this.report({ action: 'block', category: 'RATE_LIMIT_EXCEEDED', source: 'request' });
                    res.setHeader('Retry-After', String(Math.max(1, Math.ceil((rate.reset - Date.now()) / 1000))));
                    res.status(429).json({ error: 'TOO_MANY_REQUESTS' });
                    return;
                }
                const failure = this.validator.validate(req);
                if (failure) {
                    this.report({ action: 'block', category: failure.code, source: 'request' });
                    if (failure.allow) res.setHeader('Allow', failure.allow);
                    res.status(failure.status).json({ error: failure.code }); return;
                }
                const fields = collectFields(req, this.limits);
                if (!fields) {
                    this.report({ action: 'block', category: 'INSPECTION_LIMIT_EXCEEDED', source: 'request' });
                    res.status(413).json({ error: 'INSPECTION_LIMIT_EXCEEDED' }); return;
                }
                for (const event of this.inspectFields(fields)) {
                    this.report(event);
                    if (event.action === 'block') {
                        const unsafeKey = event.category === 'UNSAFE_OBJECT_KEY';
                        res.status(unsafeKey ? 400 : 403).json({ error: unsafeKey ? 'INVALID_REQUEST' : 'SECURITY_THREAT_DETECTED' });
                        return;
                    }
                }
            } catch (error) {
                this.increment('errors');
                this.recordDecision('error');
                next(error);
                return;
            }
            this.increment('passed');
            this.recordDecision('allowed');
            next();
        };
    }

    /** Install last to capture errors before a public error renderer. */
    errorHandler(): ErrorRequestHandler {
        if (!this.monitor) throw new Error('Enable monitor: true or provide a SecurityMonitor instance');
        return this.monitor.application.errorHandler();
    }

    sanitizeInput(input: string | number | boolean | Record<string, unknown>): string { return this.sanitizer.sanitize(input); }
    validateInput(input: string | number | boolean | Record<string, unknown>): boolean { return this.sanitizer.validate(input); }
    encrypt(data: string | Record<string, unknown>): EncryptedData { return this.crypto.encrypt(data); }
    decrypt(data: EncryptedData): string { return this.crypto.decrypt(data); }
    /** Legacy structural-only check. Prefer assessRequest for detector results. */
    async checkRequest(req: Request): Promise<boolean> { return !this.validator.validate(req) && !!collectFields(req, this.limits); }
    close(): void {
        if (this.closed) return;
        this.closed = true;
        this.rateLimiter?.destroy();
        this.logger.close();
    }
}

/** One-call middleware with an explicit lifecycle; existing protection defaults are preserved. */
export function secureShield(options?: ShieldOptions): ManagedRequestHandler {
    const shield = new SecureShield(options);
    return Object.assign(shield.middleware(), {
        close: () => shield.close(),
        diagnostics: () => shield.diagnostics(),
        monitor: shield.monitor,
        errorHandler: () => shield.errorHandler(),
        assessRequest: (req: Request) => shield.assessRequest(req)
    });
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
export { ApplicationMonitor } from './monitor/applicationMonitor';
export type { ApplicationMonitorOptions, ApplicationErrorEvent, ApplicationLogEvent, ApplicationLogLevel } from './monitor/applicationMonitor';
