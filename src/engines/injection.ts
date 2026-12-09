import { isAbsolute } from 'node:path';

export interface InjectionEngine {
    sqli(input: string): boolean;
    xss(input: string): boolean;
}

interface NativeBinding {
    sqli(input: string): number;
    xss(input: string): number;
}

export function checkedResult(result: unknown): boolean {
    if (result === 0) return false;
    if (result === 1) return true;
    throw new Error('Injection engine failed');
}

/** Load only an administrator-configured local addon. Never use a request value as a path. */
export function loadLibinjection(addonPath: string): InjectionEngine {
    if (!isAbsolute(addonPath)) throw new Error('Absolute native addon path required');
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const binding = require(addonPath) as NativeBinding;
    if (typeof binding.sqli !== 'function' || typeof binding.xss !== 'function') {
        throw new Error('Invalid libinjection addon');
    }
    const engine = {
        sqli: (input: string) => checkedResult(binding.sqli(input)),
        xss: (input: string) => checkedResult(binding.xss(input))
    };
    if (engine.sqli('hello') || engine.xss('hello')) throw new Error('Injection engine startup check failed');
    return engine;
}

export function inspectInjection(engine: InjectionEngine, category: 'sqli' | 'xss', input: string): boolean {
    const result = engine[category](input);
    if (typeof result !== 'boolean') throw new Error('Invalid injection engine result');
    return result;
}
