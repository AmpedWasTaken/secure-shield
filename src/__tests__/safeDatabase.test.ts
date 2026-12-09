import { SafeDatabase } from '../runtime/database';

describe('SafeDatabase', () => {
    const sql = 'SELECT name FROM customers WHERE name = ?';
    test('preserves values separately from registered SQL', async () => {
        const driver = jest.fn(async (_sql: string, _values: unknown[]) => 'ok');
        const db = new SafeDatabase({ find: { sql, parameterCount: 1 } }, driver);
        await expect(db.execute('find', ["O'Connor"])).resolves.toBe('ok');
        expect(driver).toHaveBeenCalledWith(sql, ["O'Connor"]);
    });
    test('rejects unknown statements and invalid parameter counts before execution', async () => {
        const driver = jest.fn(async () => 'ok');
        const db = new SafeDatabase({ find: { sql, parameterCount: 1 } }, driver);
        await expect(db.execute('missing', [])).rejects.toThrow('Unregistered');
        await expect(db.execute('find', [])).rejects.toThrow('parameter count');
        expect(driver).not.toHaveBeenCalled();
    });
    test('copies statement definitions at construction', async () => {
        const statements = { find: { sql, parameterCount: 1 } };
        const driver = jest.fn(async () => 'ok');
        const db = new SafeDatabase(statements, driver);
        statements.find.sql = 'changed';
        await db.execute('find', ['Alice']);
        expect(driver).toHaveBeenCalledWith(sql, ['Alice']);
    });
});
