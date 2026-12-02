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

export class RequestValidator {
    private readonly options: Required<RequestValidatorOptions>;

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
    }

    validate(req: Request): ValidationFailure | undefined {
        const { options } = this;
        if (!options.allowedMethods.includes(req.method)) return { status: 405, code: 'METHOD_NOT_ALLOWED', allow: options.allowedMethods.join(', ') };
        const contentType = req.get('content-type')?.split(';', 1)[0].trim().toLowerCase();
        if (contentType && !options.allowedContentTypes.includes(contentType)) return { status: 415, code: 'UNSUPPORTED_MEDIA_TYPE' };
        if (options.validateContentLength) {
            const length = req.get('content-length');
            if (length !== undefined) {
                if (!/^\d+$/.test(length) || !Number.isSafeInteger(Number(length))) return { status: 400, code: 'INVALID_CONTENT_LENGTH' };
                if (Number(length) > options.maxBodySize) return { status: 413, code: 'PAYLOAD_TOO_LARGE' };
            }
        }
        const host = req.get('host') || '';
        if (options.validateHost && (!host || /[\s/@\\]/.test(host))) return { status: 400, code: 'INVALID_HOST' };
        if (options.allowedHosts.length && !options.allowedHosts.some(value => value.toLowerCase() === host.toLowerCase())) return { status: 400, code: 'HOST_NOT_ALLOWED' };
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
