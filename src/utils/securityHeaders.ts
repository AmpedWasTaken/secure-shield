import { Request, Response, NextFunction } from 'express';

export interface SecurityHeadersOptions {
    /** Emit CSP as report-only rather than enforcing it. */
    cspReportOnly?: boolean;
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
    private options: Required<SecurityHeadersOptions>;

    constructor(options: SecurityHeadersOptions = {}) {
        this.options = {
            cspReportOnly: false,
            hsts: true,
            noSniff: true,
            xssFilter: false,
            frameguard: 'SAMEORIGIN',
            referrerPolicy: 'strict-origin-when-cross-origin',
            contentSecurityPolicy: true,
            ...options
        };
    }

    middleware() {
        return (_req: Request, res: Response, next: NextFunction): void => {
            // HTTP Strict Transport Security
            if (this.options.hsts) {
                res.setHeader(
                    'Strict-Transport-Security',
                    'max-age=31536000'
                );
            }

            // Prevent MIME type sniffing
            if (this.options.noSniff) {
                res.setHeader('X-Content-Type-Options', 'nosniff');
            }

            // XSS Protection Header
            res.setHeader('X-XSS-Protection', '0');

            // Frameguard
            if (this.options.frameguard) {
                res.setHeader('X-Frame-Options', this.options.frameguard);
            }

            // Referrer Policy
            res.setHeader('Referrer-Policy', this.options.referrerPolicy);

            // Content Security Policy
            if (this.options.contentSecurityPolicy) {
                res.setHeader(this.options.cspReportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy', this.getCSP());
            }

            // Remove sensitive headers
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