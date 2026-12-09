import { randomUUID } from 'node:crypto';
import type { ErrorRequestHandler } from 'express';

const kinds = ['Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError', 'Other'] as const;
type ErrorKind = typeof kinds[number];
const levels = ['debug', 'info', 'warn', 'error'] as const;
export type ApplicationLogLevel = typeof levels[number];

export interface ApplicationErrorEvent {
    id: string;
    timestamp: string;
    kind: ErrorKind;
    status: number;
}
export interface ApplicationLogEvent {
    timestamp: string;
    level: ApplicationLogLevel;
    code: string;
}
export interface ApplicationMonitorOptions {
    maxEvents?: number;
    /** Only developer-defined, non-sensitive event identifiers; never request values. */
    logCodes?: readonly string[];
}

function statusFor(error: unknown): number {
    if (typeof error !== 'object' || error === null) return 500;
    try {
        for (const key of ['status', 'statusCode']) {
            const descriptor = Object.getOwnPropertyDescriptor(error, key);
            const value: unknown = descriptor && 'value' in descriptor ? descriptor.value : undefined;
            if (typeof value === 'number' && Number.isInteger(value) && value >= 400 && value <= 599) return value;
        }
    } catch { /* do not expose exceptions from unusual error objects */ }
    return 500;
}

function kindFor(error: unknown): ErrorKind {
    try {
        if (error instanceof TypeError) return 'TypeError';
        if (error instanceof RangeError) return 'RangeError';
        if (error instanceof SyntaxError) return 'SyntaxError';
        if (error instanceof ReferenceError) return 'ReferenceError';
        if (error instanceof Error) return 'Error';
    } catch { /* never read arbitrary error fields */ }
    return 'Other';
}

function increment(value: number): number {
    return Math.min(Number.MAX_SAFE_INTEGER, value + 1);
}

/** Local application telemetry. No error messages, stacks, paths, request fields or arbitrary log text. */
export class ApplicationMonitor {
    private readonly maxEvents: number;
    private readonly codes: ReadonlySet<string>;
    private readonly errors: ApplicationErrorEvent[] = [];
    private readonly logs: ApplicationLogEvent[] = [];
    private readonly groups = new Map<string, number>();
    private readonly logCounts = { debug: 0, info: 0, warn: 0, error: 0 };
    private totalErrors = 0;
    private droppedLogs = 0;

    constructor(options: ApplicationMonitorOptions = {}) {
        this.maxEvents = options.maxEvents ?? 100;
        if (!Number.isSafeInteger(this.maxEvents) || this.maxEvents < 1 || this.maxEvents > 200) throw new RangeError('Invalid application monitor capacity');
        const codes = options.logCodes ?? [];
        if (!Array.isArray(codes) || codes.length > 64) throw new TypeError('Invalid application log codes');
        this.codes = new Set(Array.from(codes, code => {
            if (typeof code !== 'string' || !/^[A-Z][A-Z0-9_]{0,47}$/.test(code)) throw new TypeError('Invalid application log code');
            return code;
        }));
    }

    captureException(error: unknown): ApplicationErrorEvent {
        const event: ApplicationErrorEvent = {
            id: randomUUID(), timestamp: new Date().toISOString(), kind: kindFor(error), status: statusFor(error)
        };
        this.totalErrors = increment(this.totalErrors);
        // Fixed kinds and bounded status values cap group cardinality.
        const group = event.kind + ':' + event.status;
        this.groups.set(group, increment(this.groups.get(group) ?? 0));
        this.errors.push(event);
        if (this.errors.length > this.maxEvents) this.errors.shift();
        return { ...event };
    }

    captureLog(level: ApplicationLogLevel, code: string): boolean {
        if (!levels.includes(level) || !this.codes.has(code)) {
            this.droppedLogs = increment(this.droppedLogs);
            return false;
        }
        this.logCounts[level] = increment(this.logCounts[level]);
        this.logs.push({ timestamp: new Date().toISOString(), level, code });
        if (this.logs.length > this.maxEvents) this.logs.shift();
        return true;
    }

    snapshot() {
        return {
            schemaVersion: 1 as const, scope: 'process-local' as const,
            totalErrors: this.totalErrors,
            groups: Array.from(this.groups, ([key, count]) => ({ key, count })),
            logCounts: { ...this.logCounts }, droppedLogs: this.droppedLogs,
            recentErrors: this.errors.slice().reverse().map(event => ({ ...event })),
            recentLogs: this.logs.slice().reverse().map(event => ({ ...event }))
        };
    }

    /** Mount after all routes and parsers, before any other public error renderer. */
    errorHandler(): ErrorRequestHandler {
        return (error, _req, res, next): void => {
            let event: ApplicationErrorEvent;
            try {
                event = this.captureException(error);
            } catch {
                event = { id: randomUUID(), timestamp: new Date().toISOString(), kind: 'Other', status: statusFor(error) };
            }
            if (res.headersSent) {
                // Express must terminate an already-started response. Never forward the original message.
                next(new Error('Request failed after response started'));
                return;
            }
            res.setHeader('Cache-Control', 'no-store');
            res.setHeader('X-Content-Type-Options', 'nosniff');
            res.removeHeader('Content-Length');
            res.type('application/json').status(event.status).json({
                error: event.status >= 500 ? 'INTERNAL_SERVER_ERROR' : 'REQUEST_FAILED',
                reference: event.id
            });
        };
    }
}
