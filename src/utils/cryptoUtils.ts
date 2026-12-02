import crypto from 'crypto';
import { promisify } from 'util';

export interface CryptoOptions {
    saltRounds?: number;
    keyLength?: number;
    algorithm?: string;
    hashAlgorithm?: string;
    secretKey?: string | Buffer;
}

export interface HashResult {
    hash: string;
    salt: string;
}

export interface EncryptedData {
    encrypted: string;
    iv: string;
    authTag: string;
}

export class CryptoUtils {
    private options: Required<Omit<CryptoOptions, 'secretKey'>> & Pick<CryptoOptions, 'secretKey'>;
    private secretKey?: Buffer;

    constructor(options: CryptoOptions = {}) {
        this.options = {
            saltRounds: 10,
            keyLength: 32,
            algorithm: 'aes-256-gcm',
            hashAlgorithm: 'sha512',
            secretKey: options.secretKey,
            ...options
        };

        if (this.options.algorithm !== 'aes-256-gcm') throw new Error('Only aes-256-gcm is supported');
        if (options.secretKey !== undefined) {
            this.secretKey = typeof options.secretKey === 'string' ? Buffer.from(options.secretKey, 'utf8') : Buffer.from(options.secretKey);
            if (this.secretKey.length !== 32) throw new Error('Encryption key must be 32 bytes');
        }
    }

    private requireKey(): Buffer {
        if (!this.secretKey) throw new Error('An explicit encryption key is required');
        return this.secretKey;
    }

    async hashPassword(password: string): Promise<HashResult> {
        const salt = crypto.randomBytes(16);
        const hash = await promisify(crypto.pbkdf2)(
            password,
            salt,
            100000,
            this.options.keyLength,
            this.options.hashAlgorithm
        );

        return {
            hash: hash.toString('hex'),
            salt: salt.toString('hex')
        };
    }

    async verifyPassword(password: string, hash: string, salt: string): Promise<boolean> {
        if (!/^[a-f0-9]{32}$/i.test(salt) || !/^(?:[a-f0-9]{2})+$/i.test(hash) || hash.length !== this.options.keyLength * 2) return false;
        const verifyHash = await promisify(crypto.pbkdf2)(
            password,
            Buffer.from(salt, 'hex'),
            100000,
            this.options.keyLength,
            this.options.hashAlgorithm
        );

        const expected = Buffer.from(hash, 'hex');
        return expected.length === verifyHash.length && crypto.timingSafeEqual(expected, verifyHash);
    }

    encrypt(data: string | object): EncryptedData {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv(
            this.options.algorithm,
            this.requireKey(),
            iv,
            { authTagLength: 16 }
        ) as crypto.CipherGCM;

        const stringData = typeof data === 'string' ? data : JSON.stringify(data);
        
        let encrypted = cipher.update(stringData, 'utf8', 'hex');
        encrypted += cipher.final('hex');

        return {
            encrypted,
            iv: iv.toString('hex'),
            authTag: cipher.getAuthTag().toString('hex')
        };
    }

    decrypt(encryptedData: EncryptedData): string {
        if (!/^[a-f0-9]{24}$/i.test(encryptedData.iv) || !/^[a-f0-9]{32}$/i.test(encryptedData.authTag) || !/^(?:[a-f0-9]{2})*$/i.test(encryptedData.encrypted)) throw new Error('Invalid encrypted data');
        const decipher = crypto.createDecipheriv(
            this.options.algorithm,
            this.requireKey(),
            Buffer.from(encryptedData.iv, 'hex'),
            { authTagLength: 16 }
        ) as crypto.DecipherGCM;

        decipher.setAuthTag(Buffer.from(encryptedData.authTag, 'hex'));

        return Buffer.concat([decipher.update(Buffer.from(encryptedData.encrypted, 'hex')), decipher.final()]).toString('utf8');
    }

    generateToken(length: number = 32): string {
        return crypto.randomBytes(length).toString('hex');
    }

    hash(data: string): string {
        return crypto
            .createHash(this.options.hashAlgorithm)
            .update(data)
            .digest('hex');
    }

    hmac(data: string, key: string | Buffer = this.requireKey()): string {
        return crypto
            .createHmac(this.options.hashAlgorithm, key)
            .update(data)
            .digest('hex');
    }
} 