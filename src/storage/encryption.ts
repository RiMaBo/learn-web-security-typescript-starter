import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";

const KEY_LENGTH_BYTES = 32;
const NONCE_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;
const ALGORITHM = "aes-256-gcm";

export type EncryptedPayload = {
    nonce: Buffer;
    authTag: Buffer;
    ciphertext: Buffer;
};

function validateKey(key: Buffer): void {
    if (!Buffer.isBuffer(key) || key.length !== KEY_LENGTH_BYTES) {
        throw new Error(`Invalid key. Please make sure key is of a Buffer type with a length of ${KEY_LENGTH_BYTES} bytes.`);
    }
}

function validatePayload(payload: EncryptedPayload): void {
    if (!Buffer.isBuffer(payload.nonce) || payload.nonce.length !== NONCE_LENGTH_BYTES) {
        throw new Error(`Invalid nonce. Please make sure nonce is of a Buffer type with a length of ${NONCE_LENGTH_BYTES} bytes.`);
    }

    if (!Buffer.isBuffer(payload.authTag) || payload.authTag.length !== AUTH_TAG_LENGTH_BYTES) {
        throw new Error(`Invalid authTag. Please make sure authTag is of a Buffer type with a length of ${AUTH_TAG_LENGTH_BYTES} bytes.`);
    }

    if (!Buffer.isBuffer(payload.ciphertext)) {
        throw new Error("Invalid ciphertext. Pleas make sure ciphertext is of a Buffer type.");
    }
}

export function encrypt(plaintext: Buffer, key: Buffer): EncryptedPayload {
    validateKey(key);

    const nonce = randomBytes(NONCE_LENGTH_BYTES);
    const cipher = createCipheriv(ALGORITHM, key, nonce, {
        authTagLength: AUTH_TAG_LENGTH_BYTES,
    });
    const ciphertext = Buffer.concat([
        cipher.update(plaintext),
        cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    return {
        nonce: nonce,
        authTag: authTag,
        ciphertext: ciphertext,
    };
}

export function decrypt(payload: EncryptedPayload, key: Buffer): Buffer {
    validateKey(key);
    validatePayload(payload);

    try {
        const decipher = createDecipheriv(ALGORITHM, key, payload.nonce, {
        authTagLength: AUTH_TAG_LENGTH_BYTES,
        });
        decipher.setAuthTag(payload.authTag);

        return Buffer.concat([
            decipher.update(payload.ciphertext),
            decipher.final(),
        ]);
    } catch {
        throw new Error("Decryption failed.")
    }
}
