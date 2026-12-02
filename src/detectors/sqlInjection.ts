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
            /\bUNION\s+(?:ALL\s+)?SELECT\b/i,
            /\bSELECT\b[^;\r\n]{1,256}\bFROM\b/i,
            /\b(?:INSERT\s+INTO|DROP\s+TABLE|DELETE\s+FROM)\b/i,
            /(\b)(OR|AND)(\b)\s*\d+\s*=\s*\d+/i,
            /\b(?:OR|AND)\b\s*['"][^'"\r\n]{0,128}['"]\s*=\s*['"][^'"\r\n]{0,128}['"]/i,
            /\/\*[^\r\n]{0,256}\*\//i,
            /EXEC(\s|\+)+(XP|SP|MASTER)/i,
            /INFORMATION_SCHEMA/i,
            /\bCONCAT\s*\(/i
        ];
    }

    detect(input: string | Record<string, unknown>): SecurityThreat[] {
        if (typeof input !== 'string') {
            input = JSON.stringify(input) ?? '';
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