import { SecurityMonitor } from '../monitor/securityMonitor';

describe('SecurityMonitor', () => {
    const event = { action: 'block', category: 'XSS', source: 'query' };
    afterEach(() => jest.useRealTimers());

    test('keeps bounded, redacted event history and independent decision counts', () => {
        const monitor = new SecurityMonitor({ maxEvents: 2 });
        for (let i = 0; i < 3; i++) {
            monitor.recordThreat({ ...event, ...{ payload: 'private value' } });
            monitor.recordDecision('blocked');
        }
        monitor.recordDecision('allowed');
        const result = monitor.snapshot();
        expect(result.totals).toEqual({ blocked: 3, allowed: 1, error: 0, findings: 3 });
        expect(result.recent).toHaveLength(2);
        expect(result.categories.XSS).toBe(3);
        expect(JSON.stringify(result)).not.toContain('private value');
        expect(result.history).toHaveLength(60);
    });

    test('limits notifications and handles delivery errors', async () => {
        const notify = jest.fn(async () => { throw new Error('mail failed'); });
        const monitor = new SecurityMonitor({ alertThreshold: 2, notify });
        for (let i = 0; i < 6; i++) monitor.recordThreat(event);
        await new Promise<void>(resolve => setImmediate(resolve));
        expect(notify).toHaveBeenCalledTimes(1);
        expect(monitor.snapshot().notifications).toEqual({ delivered: 0, failed: 1, suppressed: 4 });
    });

    test('expires old time buckets without resetting lifetime totals', () => {
        jest.useFakeTimers().setSystemTime(new Date('2026-01-01T00:00:00Z'));
        const monitor = new SecurityMonitor();
        monitor.recordThreat(event);
        jest.setSystemTime(new Date('2026-01-01T01:00:00Z'));
        const data = monitor.snapshot();
        expect(data.totals.findings).toBe(1);
        expect(data.history.every(bucket => bucket.findings === 0)).toBe(true);
    });

    test('rejects invalid category and source values', () => {
        const monitor = new SecurityMonitor();
        monitor.recordThreat({ ...event, category: 'unknown' });
        monitor.recordThreat({ ...event, source: 'unknown' });
        expect(monitor.snapshot().totals.findings).toBe(0);
    });

    test('records structural policy rejections separately without triggering detector alerts', () => {
        const notify = jest.fn();
        const monitor = new SecurityMonitor({ maxEvents: 2, alertThreshold: 1, notify });
        monitor.recordPolicy({ action: 'block', category: 'RATE_LIMIT_EXCEEDED', source: 'request' });
        monitor.recordPolicy({ action: 'block', category: 'METHOD_NOT_ALLOWED', source: 'request' });
        monitor.recordPolicy({ action: 'block', category: 'RATE_LIMIT_EXCEEDED', source: 'request' });
        monitor.recordPolicy({ action: 'block', category: 'unrecognized', source: 'request' });
        const snapshot = monitor.snapshot();
        expect(snapshot.policyCategories.RATE_LIMIT_EXCEEDED).toBe(2);
        expect(snapshot.policyCategories.METHOD_NOT_ALLOWED).toBe(1);
        expect(snapshot.totals.findings).toBe(0);
        expect(snapshot.recent).toHaveLength(2);
        expect(snapshot.recent[0].category).toBe('RATE_LIMIT_EXCEEDED');
        expect(notify).not.toHaveBeenCalled();
    });

    test('requires an authorization callback', () => {
        const monitor = new SecurityMonitor();
        expect(() => monitor.dashboard(undefined as never)).toThrow('authorization');
    });
});
