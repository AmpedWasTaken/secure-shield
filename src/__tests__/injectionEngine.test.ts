import { checkedResult, inspectInjection, loadLibinjection } from '../engines/injection';

describe('injection engine contract', () => {
    test('only accepts explicit native statuses', () => {
        expect(checkedResult(0)).toBe(false);
        expect(checkedResult(1)).toBe(true);
        for (const value of [-1, 2, null, undefined, '0', false]) {
            expect(() => checkedResult(value)).toThrow('Injection engine failed');
        }
    });
    test('does not swallow parser errors', () => {
        const engine = { sqli: () => { throw new Error('parser error'); }, xss: () => false };
        expect(() => inspectInjection(engine, 'sqli', 'hello')).toThrow('parser error');
    });
    test('rejects relative paths', () => {
        expect(() => loadLibinjection('./addon.node')).toThrow('Absolute native addon path required');
    });
});
