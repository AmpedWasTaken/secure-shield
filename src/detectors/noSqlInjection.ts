import { SecurityThreat, DetectorOptions, QueryObject } from '../types/detector';

export class NoSQLInjectionDetector {
    private options: Required<DetectorOptions>;
    private readonly operatorPattern = /^\$[a-zA-Z]+$/;
    private readonly jsKeywords = new Set([
        'where', 'function', 'eval', 'exec', 'setTimeout', 'setInterval'
    ]);

    constructor(options: DetectorOptions = {}) {
        this.options = {
            customRules: [],
            sensitivity: 'MEDIUM',
            maxLength: 1000,
            allowedPatterns: [],
            blocklistPatterns: [],
            ...options
        };
    }

    detect(input: string | QueryObject): SecurityThreat[] {
        const threats: SecurityThreat[] = [];

        if (typeof input === 'string') {
            threats.push(...this.detectStringInjection(input));
        } else if (typeof input === 'object' && input !== null) {
            threats.push(...this.detectObjectInjection(input));
        }

        return threats;
    }

    private detectStringInjection(input: string): SecurityThreat[] {
        const threats: SecurityThreat[] = [];

        // Check for JavaScript injection attempts
        if (this.containsJavaScript(input)) {
            threats.push({
                type: 'NOSQL_INJECTION',
                severity: 'HIGH',
                description: 'JavaScript code detected in query string',
                value: input
            });
        }

        return threats;
    }

    private detectObjectInjection(obj: QueryObject): SecurityThreat[] {
        const threats: SecurityThreat[] = [];
        const seen = new WeakSet<object>();
        const stack: { value: object; depth: number }[] = [{ value: obj, depth: 0 }];
        let nodes = 0;
        while (stack.length) {
            const { value, depth } = stack.pop()!;
            if (seen.has(value)) continue;
            seen.add(value);
            if (depth > 32 || ++nodes > 2048) return [{ type: 'NOSQL_INJECTION', severity: 'MEDIUM', description: 'Inspection limit exceeded' }];
            for (const key of Object.keys(value)) {
                if (++nodes > 2048) return [{ type: 'NOSQL_INJECTION', severity: 'MEDIUM', description: 'Inspection limit exceeded' }];
                const descriptor = Object.getOwnPropertyDescriptor(value, key);
                if (!descriptor || !('value' in descriptor)) continue;
                if (this.operatorPattern.test(key)) {
                    threats.push({ type: 'NOSQL_INJECTION', severity: 'HIGH', description: 'MongoDB operator detected', location: key });
                }
                const child: unknown = descriptor.value;
                if (typeof child === 'object' && child !== null) stack.push({ value: child, depth: depth + 1 });
            }
        }
        return threats;
    }

    private containsJavaScript(input: string): boolean {
        const lowerInput = input.toLowerCase();
        return this.jsKeywords.has(lowerInput) ||
               /\bfunction\s*\([^\r\n]{0,256}\)/.test(input) ||
               /\beval\s*\(/.test(input);
    }
} 