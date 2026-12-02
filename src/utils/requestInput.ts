import type { Request } from 'express';

export interface InspectionLimits {
    maxDepth: number;
    maxNodes: number;
    maxBytes: number;
    maxFieldBytes: number;
}
export const defaultLimits: InspectionLimits = { maxDepth: 16, maxNodes: 2048, maxBytes: 65536, maxFieldBytes: 8192 };
export interface InputField { source: string; value: string; key: boolean }

export function collectFields(req: Request, limits: InspectionLimits): InputField[] | undefined {
    const stack: { source: string; value: unknown; depth: number; key: boolean }[] = [
        { source: 'body', value: req.body, depth: 0, key: false },
        { source: 'query', value: req.query, depth: 0, key: false },
        { source: 'params', value: req.params, depth: 0, key: false }
    ];
    const seen = new WeakSet<object>();
    const fields: InputField[] = [];
    let nodes = 0;
    let bytes = 0;
    while (stack.length) {
        const entry = stack.pop()!;
        if (++nodes > limits.maxNodes || entry.depth > limits.maxDepth) return undefined;
        if (typeof entry.value === 'string') {
            const size = Buffer.byteLength(entry.value);
            bytes += size;
            if (size > limits.maxFieldBytes || bytes > limits.maxBytes) return undefined;
            fields.push({ source: entry.source, value: entry.value, key: entry.key });
        } else if (entry.value !== null && typeof entry.value === 'object') {
            if (seen.has(entry.value)) return undefined;
            seen.add(entry.value);
            if (!Array.isArray(entry.value) && Object.getPrototypeOf(entry.value) !== Object.prototype && Object.getPrototypeOf(entry.value) !== null) return undefined;
            for (const key in entry.value) {
                if (!Object.prototype.hasOwnProperty.call(entry.value, key)) continue;
                if (stack.length + nodes + 2 > limits.maxNodes) return undefined;
                const desc = Object.getOwnPropertyDescriptor(entry.value, key);
                if (!desc || !('value' in desc)) return undefined;
                if (!Array.isArray(entry.value)) stack.push({ source: entry.source, value: key, depth: entry.depth + 1, key: true });
                stack.push({ source: entry.source, value: desc.value, depth: entry.depth + 1, key: false });
            }
        }
    }
    return fields;
}
