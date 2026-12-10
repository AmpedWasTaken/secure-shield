import { createHash } from 'node:crypto';
import { inspectCssAsset } from '../detectors/cssAsset';

describe('CSS asset assessment', () => {
    const css = '.card { color: #ffffff; background: #112233; display: flex; }';
    const digest = createHash('sha256').update(css).digest('hex');

    it('does not flag ordinary CSS', () => {
        expect(inspectCssAsset(css).decision).toBe('allow');
    });
    it('verifies exact bytes against a trusted digest', () => {
        expect(inspectCssAsset(Buffer.from(css), { expectedSha256: digest })).toMatchObject({ decision: 'allow', reason: 'INTEGRITY_MATCH' });
        expect(inspectCssAsset(css + ' ', { expectedSha256: digest })).toMatchObject({ decision: 'block', reason: 'INTEGRITY_MISMATCH' });
    });
    it('reviews an unusual synthetic palette without claiming malware', () => {
        const palette = Array.from({ length: 80 }, (_, i) => '.swatch-' + i + '{color:#' + (i * 193).toString(16).padStart(6, '0') + ';}').join('');
        expect(inspectCssAsset(palette)).toMatchObject({ decision: 'review', reason: 'SUSPICIOUS_CSS' });
    });
    it('does not flag repeated normal design tokens', () => {
        expect(inspectCssAsset(css.repeat(100)).decision).toBe('allow');
    });
    it('does not treat quoted strings and comments as declarations', () => {
        const text = Array.from({ length: 80 }, (_, i) => '.x{color:#' + (i * 193).toString(16).padStart(6, '0') + ';}').join('');
        expect(inspectCssAsset('/*' + text + '*/ .x{content:"' + text + '";}').decision).toBe('allow');
    });
    it('never reports an oversized asset as inspected', () => {
        expect(inspectCssAsset(css, { maxBytes: 1 })).toMatchObject({ decision: 'review', reason: 'INSPECTION_LIMIT' });
        expect(inspectCssAsset(css, { maxBytes: 1, expectedSha256: digest })).toMatchObject({ decision: 'block', reason: 'INSPECTION_LIMIT' });
    });
    it('validates options and counts UTF-8 bytes', () => {
        expect(() => inspectCssAsset(css, { expectedSha256: 'bad' })).toThrow();
        expect(() => inspectCssAsset(css, { maxBytes: Infinity })).toThrow();
        expect(inspectCssAsset('é').bytes).toBe(2);
    });
});
