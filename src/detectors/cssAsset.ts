import { createHash } from 'node:crypto';

export interface CssAssetOptions {
    /** Trusted SHA-256 hex digest from a reviewed build manifest, not from the request. */
    expectedSha256?: string;
    /** Maximum asset size; defaults to 256 KiB and may not exceed 4 MiB. */
    maxBytes?: number;
}

export interface CssAssetAssessment {
    decision: 'allow' | 'review' | 'block';
    reason: 'INTEGRITY_MATCH' | 'INTEGRITY_MISMATCH' | 'INSPECTION_LIMIT' | 'SUSPICIOUS_CSS' | 'NO_HEURISTIC_MATCH';
    bytes: number;
}

/**
 * Inspect a complete local CSS asset, without fetching URLs or executing/decoding content.
 * Only a trusted digest mismatch is conclusive. Heuristic matches are review-only.
 * An allow decision without a trusted digest is not a guarantee of safety.
 */
export function inspectCssAsset(css: string | Buffer, options: CssAssetOptions = {}): CssAssetAssessment {
    const limit = options.maxBytes ?? 256 * 1024;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 4 * 1024 * 1024) {
        throw new RangeError('Invalid CSS inspection limit');
    }
    const expected = options.expectedSha256;
    if (expected !== undefined && !/^[a-f0-9]{64}$/i.test(expected)) {
        throw new TypeError('Invalid trusted CSS SHA-256 digest');
    }
    const bytes = typeof css === 'string' ? Buffer.byteLength(css, 'utf8') : css.byteLength;
    if (bytes > limit) {
        return { decision: expected === undefined ? 'review' : 'block', reason: 'INSPECTION_LIMIT', bytes };
    }
    if (expected !== undefined) {
        const actual = createHash('sha256').update(css).digest('hex');
        const match = actual === expected.toLowerCase();
        return { decision: match ? 'allow' : 'block', reason: match ? 'INTEGRITY_MATCH' : 'INTEGRITY_MISMATCH', bytes };
    }

    // Conservative structural heuristic; no extraction of encoded bytes.
    // Avoid counting color-like text inside quoted strings or comments.
    const source = typeof css === 'string' ? css : css.toString('utf8');
    const parts: string[] = [];
    let start = 0;
    for (let i = 0; i < source.length; i++) {
        const c = source[i];
        const comment = c === '/' && source[i + 1] === '*';
        if (!comment && c !== '"' && c !== "'") continue;
        parts.push(source.slice(start, i), ' ');
        if (comment) {
            const end = source.indexOf('*/', i + 2);
            i = end === -1 ? source.length : end + 1;
        } else {
            for (i++; i < source.length; i++) {
                if (source[i] === '\\') i++;
                else if (source[i] === c) break;
            }
        }
        start = i + 1;
    }
    parts.push(source.slice(start));
    const clean = parts.join('');
    const colors = new Set<string>();
    let count = 0;
    let declarations = 0;
    const entries = /(?:^|[;{])\s*(?:--[\w-]+|[a-z-]+)\s*:\s*([^;{}]*)/gi;
    let entry: RegExpExecArray | null;
    while ((entry = entries.exec(clean)) !== null) {
        declarations++;
        const value = entry[1].trim().toLowerCase();
        if (/^#[0-9a-f]{6}$/.test(value) || /^rgb\(\s*\d{1,3}(?:\s*,\s*|\s+)\d{1,3}(?:\s*,\s*|\s+)\d{1,3}\s*\)$/.test(value)) {
            count++;
            colors.add(value.replace(/\s+/g, ''));
        }
    }
    const suspicious = count >= 64 && colors.size / count >= 0.9 && count / declarations >= 0.5;
    return { decision: suspicious ? 'review' : 'allow', reason: suspicious ? 'SUSPICIOUS_CSS' : 'NO_HEURISTIC_MATCH', bytes };
}
