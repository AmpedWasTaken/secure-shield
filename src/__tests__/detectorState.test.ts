import { SQLInjectionDetector } from '../detectors/sqlInjection';
import { PayloadDetector } from '../detectors/payloadDetector';
import { XSSDetector } from '../detectors/xss';

describe('detector regex state', () => {
    it('returns stable SQL detection results across repeated calls', () => {
        const detector = new SQLInjectionDetector();
        const baseline = detector.detect('UNION SELECT');
        expect(baseline.length).toBeGreaterThan(0);
        for (let i = 0; i < 100; i++) {
            expect(detector.detect('UNION SELECT')).toEqual(baseline);
        }
        expect(detector.detect('ordinary text')).toEqual([]);
    });

    it('handles global and sticky custom patterns without mutating caller state', () => {
        for (const flags of ['g', 'y', 'gy']) {
            const pattern = new RegExp('custom-marker', flags);
            pattern.lastIndex = 3;
            const sql = new SQLInjectionDetector({ customRules: [pattern] });
            const payload = new PayloadDetector({ customRules: [pattern] });
            const xss = new XSSDetector({ patterns: [pattern] });
            for (let i = 0; i < 100; i++) {
                expect(sql.detect('custom-marker')).toHaveLength(1);
                expect(payload.detect('custom-marker')).toHaveLength(1);
                expect(xss.detect('custom-marker')).toHaveLength(1);
                expect(pattern.lastIndex).toBe(3);
            }
        }
    });
});
