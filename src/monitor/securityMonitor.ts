import type { Request, Response, NextFunction } from 'express';
import { ApplicationMonitor, ApplicationMonitorOptions } from './applicationMonitor';

const categories = ['XSS', 'SQL_INJECTION', 'NOSQL_INJECTION', 'MALICIOUS_PAYLOAD', 'UNSAFE_OBJECT_KEY'] as const;
const policyCategories = ['RATE_LIMIT_EXCEEDED', 'METHOD_NOT_ALLOWED', 'UNSUPPORTED_MEDIA_TYPE', 'INVALID_CONTENT_LENGTH', 'PAYLOAD_TOO_LARGE', 'INVALID_HOST', 'HOST_NOT_ALLOWED', 'INVALID_CHARACTERS', 'INSPECTION_LIMIT_EXCEEDED'] as const;
type Category = typeof categories[number];
type PolicyCategory = typeof policyCategories[number];
type Action = 'block' | 'monitor';
type Outcome = 'allowed' | 'blocked' | 'error';
const sources = ['body', 'query', 'params'] as const;
type Source = typeof sources[number];

export interface MonitorEvent {
    timestamp: string;
    action: Action;
    category: Category | PolicyCategory;
    source: Source | 'request';
}

export interface MonitorAlert {
    timestamp: string;
    findingsInMinute: number;
    latest: MonitorEvent;
}

export interface MonitorOptions {
    application?: ApplicationMonitorOptions;
    maxEvents?: number;
    alertThreshold?: number;
    cooldownMs?: number;
    notify?: (alert: MonitorAlert) => void | Promise<void>;
}

interface MinuteBucket {
    minute: number;
    allowed: number;
    blocked: number;
    error: number;
    findings: number;
}

type Authorize = (request: Request) => boolean | Promise<boolean>;

function boundedInteger(value: number, min: number, max: number): number {
    if (!Number.isSafeInteger(value) || value < min || value > max) throw new RangeError('Invalid monitor option');
    return value;
}

function escapeHtml(value: string): string {
    const entities: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    return value.replace(/[&<>"']/g, char => entities[char] ?? char);
}

/** Process-local, bounded telemetry. No request values, addresses, URLs or credentials. */
export class SecurityMonitor {
    readonly application: ApplicationMonitor;
    private readonly recent: MonitorEvent[] = [];
    private readonly history = new Map<number, MinuteBucket>();
    private readonly totals = { allowed: 0, blocked: 0, error: 0, findings: 0 };
    private readonly counts: Record<Category, number> = {
        XSS: 0, SQL_INJECTION: 0, NOSQL_INJECTION: 0, MALICIOUS_PAYLOAD: 0, UNSAFE_OBJECT_KEY: 0
    };
    private readonly policyCounts: Record<PolicyCategory, number> = {
        RATE_LIMIT_EXCEEDED: 0, METHOD_NOT_ALLOWED: 0, UNSUPPORTED_MEDIA_TYPE: 0,
        INVALID_CONTENT_LENGTH: 0, PAYLOAD_TOO_LARGE: 0, INVALID_HOST: 0,
        HOST_NOT_ALLOWED: 0, INVALID_CHARACTERS: 0, INSPECTION_LIMIT_EXCEEDED: 0
    };
    private readonly maxEvents: number;
    private readonly threshold: number;
    private readonly cooldown: number;
    private readonly notify?: MonitorOptions['notify'];
    private lastAlert = -Infinity;
    private notifying = false;
    private notifications = { delivered: 0, failed: 0, suppressed: 0 };

    constructor(options: MonitorOptions = {}) {
        this.application = new ApplicationMonitor(options.application);
        this.maxEvents = boundedInteger(options.maxEvents ?? 100, 1, 200);
        this.threshold = boundedInteger(options.alertThreshold ?? 10, 1, 100000);
        this.cooldown = boundedInteger(options.cooldownMs ?? 300000, 1000, 86400000);
        this.notify = options.notify;
    }

    private bucket(now: number): MinuteBucket {
        const minute = Math.floor(now / 60000);
        for (const key of this.history.keys()) {
            if (key < minute - 59 || key > minute) this.history.delete(key);
        }
        let bucket = this.history.get(minute);
        if (!bucket) {
            bucket = { minute, allowed: 0, blocked: 0, error: 0, findings: 0 };
            this.history.set(minute, bucket);
        }
        return bucket;
    }

    recordDecision(outcome: Outcome): void {
        if (outcome !== 'allowed' && outcome !== 'blocked' && outcome !== 'error') return;
        this.totals[outcome]++;
        this.bucket(Date.now())[outcome]++;
    }

    recordThreat(input: { action: string; category: string; source: string }): void {
        if ((input.action !== 'block' && input.action !== 'monitor') ||
            !categories.includes(input.category as Category) || !sources.includes(input.source as Source)) return;
        const now = Date.now();
        const category = input.category as Category;
        const event: MonitorEvent = {
            timestamp: new Date(now).toISOString(),
            action: input.action,
            category,
            source: input.source as Source
        };
        this.recent.push(event);
        if (this.recent.length > this.maxEvents) this.recent.shift();
        this.counts[category]++;
        this.totals.findings++;
        const bucket = this.bucket(now);
        bucket.findings++;
        if (!this.notify || bucket.findings < this.threshold) return;
        if (this.notifying || now - this.lastAlert < this.cooldown) {
            this.notifications.suppressed++;
            return;
        }
        this.lastAlert = now;
        this.notifying = true;
        const alert: MonitorAlert = { timestamp: event.timestamp, findingsInMinute: bucket.findings, latest: { ...event } };
        // One in-flight delivery, no unbounded retry queue and no unhandled rejection.
        void Promise.resolve().then(() => this.notify!(alert)).then(
            () => { this.notifications.delivered++; },
            () => { this.notifications.failed++; }
        ).finally(() => { this.notifying = false; });
    }

    /** Separate request-policy rejections from detector findings and alerts. */
    recordPolicy(input: { action: string; category: string; source: string }): void {
        if (input.action !== 'block' || input.source !== 'request' ||
            !policyCategories.includes(input.category as PolicyCategory)) return;
        const category = input.category as PolicyCategory;
        this.policyCounts[category] = Math.min(Number.MAX_SAFE_INTEGER, this.policyCounts[category] + 1);
        this.recent.push({ timestamp: new Date().toISOString(), action: 'block', category, source: 'request' });
        if (this.recent.length > this.maxEvents) this.recent.shift();
    }

    snapshot() {
        const minute = this.bucket(Date.now()).minute;
        return {
            scope: 'process-local' as const,
            application: this.application.snapshot(),
            totals: { ...this.totals },
            categories: { ...this.counts },
            policyCategories: { ...this.policyCounts },
            notifications: { ...this.notifications },
            history: Array.from({ length: 60 }, (_, index) => {
                const key = minute - 59 + index;
                const bucket = this.history.get(key);
                return { timestamp: new Date(key * 60000).toISOString(), allowed: bucket?.allowed ?? 0,
                    blocked: bucket?.blocked ?? 0, error: bucket?.error ?? 0, findings: bucket?.findings ?? 0 };
            }),
            recent: this.recent.slice().reverse().map(event => ({ ...event }))
        };
    }

    /** Explicitly mount behind the application's existing administrator authentication. */
    dashboard(authorize: Authorize, format: 'html' | 'json' = 'html') {
        if (typeof authorize !== 'function') throw new TypeError('Administrator authorization is required');
        return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
            try {
                res.setHeader('Cache-Control', 'no-store');
                res.setHeader('X-Content-Type-Options', 'nosniff');
                res.setHeader('X-Frame-Options', 'DENY');
                if (await authorize(req) !== true) { res.status(403).json({ error: 'FORBIDDEN' }); return; }
                const data = this.snapshot();
                if (format === 'json') { res.json(data); return; }
                res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
                res.type('html').send(renderDashboard(data));
            } catch (error) { next(error); }
        };
    }
}

function renderDashboard(data: ReturnType<SecurityMonitor['snapshot']>): string {
    const cards = Object.entries(data.totals).map(([name, count]) =>
        '<article><span>' + escapeHtml(name) + '</span><strong>' + count + '</strong></article>').join('');
    const max = Math.max(1, ...data.history.map(bucket => bucket.findings));
    const bars = data.history.map(bucket => '<i title="' + escapeHtml(bucket.timestamp) + ': ' + bucket.findings +
        '" style="height:' + Math.max(2, Math.round(bucket.findings / max * 100)) + '%"></i>').join('');
    const categories = Object.entries(data.categories).map(([name, count]) =>
        '<tr><td>' + escapeHtml(name) + '</td><td>' + count + '</td></tr>').join('');
    const policies = Object.entries(data.policyCategories).map(([name, count]) =>
        '<tr><td>' + escapeHtml(name) + '</td><td>' + count + '</td></tr>').join('');
    const errors = data.application.recentErrors.map(event =>
        '<tr><td>' + escapeHtml(event.timestamp) + '</td><td>' + escapeHtml(event.id) + '</td><td>' +
        escapeHtml(event.kind) + '</td><td>' + event.status + '</td></tr>').join('');
    const logs = data.application.recentLogs.map(event =>
        '<tr><td>' + escapeHtml(event.timestamp) + '</td><td>' + escapeHtml(event.level) + '</td><td>' + escapeHtml(event.code) + '</td></tr>').join('');
    const events = data.recent.map(event => '<tr><td>' + escapeHtml(event.timestamp) + '</td><td>' +
        escapeHtml(event.category) + '</td><td>' + escapeHtml(event.action) + '</td><td>' +
        escapeHtml(event.source) + '</td></tr>').join('');
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
        '<title>Secure Shield Monitor</title><style>body{margin:0;background:#0b1220;color:#e5edf6;font:15px system-ui,sans-serif}main{max-width:1080px;margin:auto;padding:28px}h1{font-size:30px;margin:0}h2{font-size:18px;margin:28px 0 12px}p,span{color:#a6b8ca}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px}article,table,.chart{background:#121f30;border:1px solid #28394c;border-radius:12px}article{padding:18px}article span{display:block;text-transform:capitalize}strong{display:block;font-size:32px;margin-top:8px;color:#75e5ce}.chart{height:120px;display:flex;align-items:end;gap:3px;padding:12px}.chart i{flex:1;background:#45cdb3;border-radius:2px 2px 0 0}.scroll{overflow:auto}table{width:100%;border-spacing:0;text-align:left}th,td{padding:12px;border-bottom:1px solid #28394c;white-space:nowrap}th{color:#a6b8ca}tr:last-child td{border-bottom:0}small{color:#a6b8ca}</style></head><body><main>' +
        '<h1>Secure Shield Monitor</h1><p>Process-local telemetry · reload to refresh · no raw request data</p><section>' + cards +
        '</section><h2>Findings · last 60 minutes</h2><div class="chart" role="img" aria-label="Findings by minute">' + bars +
        '</div><h2>Detection categories</h2><table><thead><tr><th>Category</th><th>Findings</th></tr></thead><tbody>' + categories +
        '</tbody></table><h2>Request policy rejections</h2><table><thead><tr><th>Category</th><th>Rejections</th></tr></thead><tbody>' + policies + '</tbody></table><h2>Recent security events</h2><div class="scroll"><table><thead><tr><th>UTC time</th><th>Category</th><th>Action</th><th>Source</th></tr></thead><tbody>' +
        (events || '<tr><td colspan="4">No findings recorded.</td></tr>') +
        '</tbody></table></div><h2>Owner notifications</h2><p>Delivered: ' + data.notifications.delivered + ' · Failed: ' +
        data.notifications.failed + ' · Suppressed: ' + data.notifications.suppressed +
        '</p><h2>Application errors</h2><p>Total captured: ' + data.application.totalErrors +
        '</p><div class="scroll"><table><thead><tr><th>UTC time</th><th>Reference</th><th>Kind</th><th>Status</th></tr></thead><tbody>' +
        (errors || '<tr><td colspan="4">No application errors recorded.</td></tr>') + '</tbody></table></div>' +
        '<h2>Structured application logs</h2><p>Rejected log events: ' + data.application.droppedLogs +
        '</p><div class="scroll"><table><thead><tr><th>UTC time</th><th>Level</th><th>Code</th></tr></thead><tbody>' +
        (logs || '<tr><td colspan="3">No application logs recorded.</td></tr>') + '</tbody></table></div>' +
        '<small>Counts represent detector findings and middleware decisions, not confirmed attacks. Data resets on process restart.</small></main></body></html>';
}
