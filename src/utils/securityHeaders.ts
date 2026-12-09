import { Request, Response, NextFunction } from 'express';
import { validateHeaderValue } from 'node:http';

export interface SecurityHeadersOptions {
    /** Emit CSP as report-only rather than enforcing it. */
    cspReportOnly?: boolean;
    /** Respect response security headers already set by upstream application middleware. */
    preserveExisting?: boolean;
    hsts?: boolean;
    noSniff?: boolean;
    xssFilter?: boolean;
    frameguard?: 'DENY' | 'SAMEORIGIN' | false;
    referrerPolicy?: string;
    contentSecurityPolicy?: boolean | {
        directives?: {
            [key: string]: string[];
        };
    };
}

export class SecurityHeaders {
    private readonly options: Required<SecurityHeadersOptions>;
    private readonly responseHeaders: ReadonlyArray<readonly [string, string]>;

    constructor(options: SecurityHeadersOptions = {}) {
        this.options = {
            cspReportOnly: false,
            preserveExisting: false,
            hsts: true,
            noSniff: true,
            xssFilter: false,
            frameguard: 'SAMEORIGIN',
            referrerPolicy: 'strict-origin-when-cross-origin',
            contentSecurityPolicy: true,
            ...options
        };
        const headers: Array<readonly [string, string]> = [];
        if (this.options.hsts) headers.push(['Strict-Transport-Security', 'max-age=31536000']);
        if (this.options.noSniff) headers.push(['X-Content-Type-Options', 'nosniff']);
        headers.push(['X-XSS-Protection', '0']);
        if (this.options.frameguard) headers.push(['X-Frame-Options', this.options.frameguard]);
        headers.push(['Referrer-Policy', this.options.referrerPolicy]);
        if (this.options.contentSecurityPolicy) {
            headers.push([this.options.cspReportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy', this.getCSP()]);
        }
        // Validate static configuration at startup rather than on every request.
        for (const [name, value] of headers) validateHeaderValue(name, value);
        this.responseHeaders = headers;
    }

    middleware() {
        return (_req: Request, res: Response, next: NextFunction): void => {
            for (const [name, value] of this.responseHeaders) {
                if (this.options.preserveExisting && res.hasHeader(name)) continue;
                res.setHeader(name, value);
            }
            res.removeHeader('X-Powered-By');
            res.removeHeader('Server');
            next();
        };
    }

    private getCSP(): string {
        const defaultDirectives = {
            "default-src": ["'self'"],
            "script-src": ["'self'"],
            "style-src": ["'self'", "'unsafe-inline'"],
            "img-src": ["'self'", "data:", "https:"],
            "font-src": ["'self'"],
            "connect-src": ["'self'"],
            "media-src": ["'self'"],
            "object-src": ["'none'"],
            "frame-src": ["'self'"],
            "base-uri": ["'self'"],
            "form-action": ["'self'"],
            "frame-ancestors": ["'self'"]
        };

        const directives = typeof this.options.contentSecurityPolicy === 'object'
            ? { ...defaultDirectives, ...this.options.contentSecurityPolicy.directives }
            : defaultDirectives;

        return Object.entries(directives)
            .map(([key, values]) => `${key} ${values.join(' ')}`)
            .join('; ');
    }
} 