import express from 'express';
import type { Request, Response } from 'express';
import type { AddressInfo } from 'node:net';
import { ApplicationMonitor, secureShield } from '../index';

describe('ApplicationMonitor', () => {
    it('never stores raw error details and bounds recent events', () => {
        const monitor = new ApplicationMonitor({ maxEvents: 2 });
        const first = monitor.captureException(new Error('private database detail'));
        monitor.captureException(new TypeError('private token'));
        monitor.captureException(new Error('private server path'));
        const snapshot = monitor.snapshot();
        expect(snapshot.totalErrors).toBe(3);
        expect(snapshot.recentErrors).toHaveLength(2);
        expect(snapshot.recentErrors.some(event => event.id === first.id)).toBe(false);
        expect(snapshot.groups).toContainEqual({ key: 'Error:500', count: 2 });
        expect(JSON.stringify(snapshot)).not.toContain('private');
    });

    it('accepts only configured structured log codes', () => {
        const monitor = new ApplicationMonitor({ maxEvents: 1, logCodes: ['ORDER_CREATED'] });
        expect(monitor.captureLog('info', 'ORDER_CREATED')).toBe(true);
        expect(monitor.captureLog('warn', 'PRIVATE_TOKEN')).toBe(false);
        expect(monitor.captureLog('info', 'ORDER_CREATED')).toBe(true);
        const snapshot = monitor.snapshot();
        expect(snapshot.recentLogs).toHaveLength(1);
        expect(snapshot.logCounts.info).toBe(2);
        expect(snapshot.droppedLogs).toBe(1);
        expect(JSON.stringify(snapshot)).not.toContain('PRIVATE_TOKEN');
    });

    it('preserves valid error status without reading a status getter', () => {
        const monitor = new ApplicationMonitor();
        const error = Object.assign(new Error('private'), { status: 422 });
        expect(monitor.captureException(error).status).toBe(422);
        const getter = jest.fn(() => 400);
        const unsafe = Object.defineProperty(new Error('private'), 'status', { get: getter });
        expect(monitor.captureException(unsafe).status).toBe(500);
        expect(getter).not.toHaveBeenCalled();
        expect(monitor.captureException({ statusCode: 200 }).status).toBe(500);
    });

    it('delegates already-started responses without forwarding private errors', () => {
        const monitor = new ApplicationMonitor();
        const res = { headersSent: true, json: jest.fn() } as unknown as Response;
        const next = jest.fn();
        const handler = monitor.errorHandler();
        expect(handler.length).toBe(4);
        handler(new Error('private detail'), {} as Request, res, next);
        expect(next).toHaveBeenCalledTimes(1);
        expect(next.mock.calls[0][0].message).not.toContain('private');
        expect(res.json).not.toHaveBeenCalled();
    });

    it('protects an actual local Express response and correlates its reference', async () => {
        const app = express();
        const protection = secureShield({ profile: 'onboarding', monitor: true });
        app.use(protection);
        app.get('/failure', () => { throw new Error('private database detail'); });
        app.use(protection.errorHandler());
        const server = app.listen(0, '127.0.0.1');
        try {
            await new Promise<void>((resolve, reject) => {
                server.once('listening', resolve);
                server.once('error', reject);
            });
            const { port } = server.address() as AddressInfo;
            const response = await fetch('http://127.0.0.1:' + port + '/failure');
            expect(response.status).toBe(500);
            expect(response.headers.get('cache-control')).toBe('no-store');
            const body = await response.json() as { error: string; reference: string };
            expect(body).toEqual({ error: 'INTERNAL_SERVER_ERROR', reference: expect.any(String) });
            const snapshot = protection.monitor!.snapshot().application;
            expect(snapshot.recentErrors[0].id).toBe(body.reference);
            expect(JSON.stringify(snapshot)).not.toContain('private database detail');
        } finally {
            server.closeAllConnections();
            await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
            protection.close();
        }
    });
});
