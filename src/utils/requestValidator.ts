import type { Request, Response, NextFunction } from 'express';

export interface RequestValidatorOptions {
    maxBodySize?: number;
    allowedMethods?: string[];
    allowedContentTypes?: string[];
    validateContentLength?: boolean;
    validateHost?: boolean;
    allowedHosts?: string[];
}

export interface ValidationFailure { status: number; code: string; allow?: string }

function normalizeList(values: string[], normalize: (value: string) => string, valid: (value: string) => boolean, name: string): string[] {
    if (!Array.isArray(values)) throw new TypeError('Invalid ' + name);
    const result = Array.from(values, value => {
        if (typeof value !== 'string') throw new TypeError('Invalid ' + name);
        const normalized = normalize(value);
        if (!valid(normalized)) throw new TypeError('Invalid ' + name);
        return normalized;
    });
    return Array.from(new Set(result));
}

export class RequestValidator {
    private readonly options: Required<RequestValidatorOptions>;
    private readonly methods: ReadonlySet<string>;
    private readonly contentTypes: ReadonlySet<string>;
    private readonly hosts: ReadonlySet<string>;
    private readonly allowHeader: string;

    constructor(options: RequestValidatorOptions = {}) {
        this.options = {
            maxBodySize: 1024 * 1024,
            allowedMethods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
            allowedContentTypes: ['application/json', 'application/x-www-form-urlencoded', 'multipart/form-data'],
            validateContentLength: true,
            validateHost: true,
            allowedHosts: [],
            ...options
        };
        if (!Number.isSafeInteger(this.options.maxBodySize) || this.options.maxBodySize < 1) throw new RangeError('Invalid maxBodySize');
        if (typeof this.options.validateContentLength !== 'boolean' || typeof this.options.validateHost !== 'boolean') {
            throw new TypeError('Invalid request validation flags');
        }
        const token = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
        this.methods = new Set(normalizeList(this.options.allowedMethods, value => value.trim().toUpperCase(), value => token.test(value), 'allowedMethods'));
        this.contentTypes = new Set(normalizeList(this.options.allowedContentTypes, value => value.trim().toLowerCase(), value => {
            const parts = value.split('/');
            return parts.length === 2 && parts.every(part => token.test(part) && !part.includes('*'));
        }, 'allowedContentTypes'));
        this.hosts = new Set(normalizeList(this.options.allowedHosts, value => value.trim().toLowerCase(), value => value.length > 0 && !/[\s/@\\]/.test(value), 'allowedHosts'));
        this.allowHeader = Array.from(this.methods).join(', ');
    }

    validate(req: Request): ValidationFailure | undefined {
        const { options } = this;
        if (!this.methods.has(req.method)) return { status: 405, code: 'METHOD_NOT_ALLOWED', allow: this.allowHeader };
        const contentType = req.get('content-type')?.split(';', 1)[0].trim().toLowerCase();
        if (contentType && !this.contentTypes.has(contentType)) return { status: 415, code: 'UNSUPPORTED_MEDIA_TYPE' };
        if (options.validateContentLength) {
            const length = req.get('content-length');
            if (length !== undefined) {
                if (!/^\d+$/.test(length) || !Number.isSafeInteger(Number(length))) return { status: 400, code: 'INVALID_CONTENT_LENGTH' };
                if (Number(length) > options.maxBodySize) return { status: 413, code: 'PAYLOAD_TOO_LARGE' };
            }
        }
        const host = req.get('host') || '';
        if (options.validateHost && (!host || /[\s/@\\]/.test(host))) return { status: 400, code: 'INVALID_HOST' };
        if (this.hosts.size && !this.hosts.has(host.toLowerCase())) return { status: 400, code: 'HOST_NOT_ALLOWED' };
        // eslint-disable-next-line no-control-regex
        if (/[\x00-\x1f\x7f]/.test(req.url || '') || /[\x00-\x1f\x7f]/.test(host)) return { status: 400, code: 'INVALID_CHARACTERS' };
        return undefined;
    }

    middleware() {
        return (req: Request, res: Response, next: NextFunction): void => {
            try {
                const failure = this.validate(req);
                if (failure) {
                    if (failure.allow) res.setHeader('Allow', failure.allow);
                    res.status(failure.status).json({ error: failure.code });
                    return;
                }
                next();
            } catch (error) {
                next(error);
            }
        };
    }
}
