import { testPattern } from '../utils/testPattern';
import { SecurityThreat, DetectorOptions } from '../types/detector';

export class SQLInjectionDetector {
    private options: Required<DetectorOptions>;
    private readonly sqlPatterns: RegExp[];

    constructor(options: DetectorOptions = {}) {
        this.options = {
            customRules: [],
            sensitivity: 'MEDIUM',
            maxLength: 1000,
            allowedPatterns: [],
            blocklistPatterns: [],
            ...options
        };

        this.sqlPatterns = [
            /(\b)(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)(\b)/i,
            /(\b)(FROM|INTO|WHERE|TABLE)(\b)/i,
            /(\b)(OR|AND)(\b)\s*\d+\s*=\s*\d+/i,
            /(\b)(OR|AND)(\b)\s*['"].*?['"]\s*=\s*['"].*?['"]/i,
            /--[^\n]*/i,
            /;.*/i,
            /\/\*.*?\*\//i,
            /EXEC(\s|\+)+(XP|SP|MASTER)/i,
            /INFORMATION_SCHEMA/i,
            /CONCAT\s*\([^\)]*\)/i
        ];
    }

    detect(input: string | Record<string, unknown>): SecurityThreat[] {
        if (typeof input !== 'string') {
            input = JSON.stringify(input);
        }

        const threats: SecurityThreat[] = [];

        // Check input length
        if (input.length > this.options.maxLength) {
            threats.push({
                type: 'SQL_INJECTION',
                severity: 'MEDIUM',
                description: 'Input exceeds maximum allowed length'
            });
            return threats;
        }

        // Check custom rules
        this.options.customRules.forEach(pattern => {
            if (testPattern(pattern, input)) {
                threats.push({
                    type: 'SQL_INJECTION',
                    severity: 'HIGH',
                    description: 'Custom SQL injection pattern detected',
                    value: input
                });
            }
        });

        // Check predefined patterns
        this.sqlPatterns.forEach(pattern => {
            if (testPattern(pattern, input)) {
                threats.push({
                    type: 'SQL_INJECTION',
                    severity: 'HIGH',
                    description: 'SQL injection pattern detected',
                    value: input
                });
            }
        });

        return threats;
    }
} 