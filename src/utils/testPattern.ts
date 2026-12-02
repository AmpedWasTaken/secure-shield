export function testPattern(pattern: RegExp, input: string): boolean {
    if (pattern.global || pattern.sticky) {
        return new RegExp(pattern.source, pattern.flags).test(input);
    }

    return pattern.test(input);
}
