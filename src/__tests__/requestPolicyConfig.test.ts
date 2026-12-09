import type { Request } from 'express';
import { RequestValidator } from '../utils/requestValidator';

function request(method = 'GET', headers: Record<string, string> = {}): Request {
    const values: Record<string, string> = { host: 'example.test', ...headers };
    return { method, url: '/', get: (name: string) => values[name.toLowerCase()] } as Request;
}

describe('request policy configuration', () => {
    it('normalizes and deduplicates configured methods and exact media types', () => {
        const validator = new RequestValidator({
            allowedMethods: [' get ', 'GET', 'post'],
            allowedContentTypes: [' Application/JSON ', 'application/problem+json'],
            allowedHosts: [' EXAMPLE.TEST ']
        });
        expect(validator.validate(request('GET'))).toBeUndefined();
        expect(validator.validate(request('POST', { 'content-type': 'application/problem+json; charset=utf-8' }))).toBeUndefined();
        expect(validator.validate(request('PUT'))).toEqual({ status: 405, code: 'METHOD_NOT_ALLOWED', allow: 'GET, POST' });
        expect(validator.validate(request('POST', { 'content-type': 'text/plain' }))?.status).toBe(415);
    });

    it('does not let mutations of caller-owned configuration change a live policy', () => {
        const methods = ['GET'];
        const types = ['application/json'];
        const hosts = ['example.test'];
        const validator = new RequestValidator({ allowedMethods: methods, allowedContentTypes: types, allowedHosts: hosts });
        methods.push('POST');
        types.push('text/plain');
        hosts.push('other.test');
        expect(validator.validate(request('POST'))?.status).toBe(405);
        expect(validator.validate(request('GET', { 'content-type': 'text/plain' }))?.status).toBe(415);
        expect(validator.validate(request('GET', { host: 'other.test' }))?.code).toBe('HOST_NOT_ALLOWED');
    });

    it('rejects invalid policy configuration during construction', () => {
        expect(() => new RequestValidator({ allowedMethods: ['bad method'] })).toThrow('allowedMethods');
        expect(() => new RequestValidator({ allowedContentTypes: ['application/*'] })).toThrow('allowedContentTypes');
        expect(() => new RequestValidator({ allowedHosts: [''] })).toThrow('allowedHosts');
        expect(() => new RequestValidator({ allowedMethods: Array(1) })).toThrow('allowedMethods');
        expect(() => new RequestValidator({ maxBodySize: 0 })).toThrow('maxBodySize');
    });
});
