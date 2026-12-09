/**
 * Explicit safe database adapter. Register only static, developer-owned SQL.
 * Drivers must implement real parameter binding; never use a string-interpolating adapter.
 */
export type SqlValue = string | number | boolean | null | Date | Buffer;
export interface Statement {
    readonly sql: string;
    readonly parameterCount: number;
}
export class SafeDatabase<Result> {
    private readonly statements = new Map<string, Readonly<Statement>>();

    constructor(
        statements: Readonly<Record<string, Statement>>,
        private readonly executeBound: (sql: string, values: SqlValue[]) => Promise<Result>
    ) {
        for (const [name, statement] of Object.entries(statements)) {
            if (!name || typeof statement.sql !== 'string' || !statement.sql.trim() ||
                !Number.isSafeInteger(statement.parameterCount) || statement.parameterCount < 0) {
                throw new TypeError('Invalid registered statement');
            }
            this.statements.set(name, Object.freeze({ ...statement }));
        }
    }

    async execute(name: string, values: readonly SqlValue[]): Promise<Result> {
        const statement = this.statements.get(name);
        if (!statement) throw new Error('Unregistered SQL statement');
        if (!Array.isArray(values) || values.length !== statement.parameterCount) {
            throw new TypeError('Invalid SQL parameter count');
        }
        const snapshot = Array.from(values);
        for (const value of snapshot) {
            if (!(value === null || typeof value === 'string' || typeof value === 'boolean' ||
                (typeof value === 'number' && Number.isFinite(value)) ||
                (value instanceof Date && Number.isFinite(value.getTime())) || Buffer.isBuffer(value))) {
                throw new TypeError('Invalid SQL parameter type');
            }
        }
        return this.executeBound(statement.sql, snapshot);
    }
}
