'use strict';

const crypto = require('crypto');

// ── Constants ────────────────────────────────────────────────────────────────
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16;         // 128-bit IV for GCM
const AUTH_TAG_LENGTH = 16;   // 128-bit authentication tag
const KEY_BYTE_LENGTH = 32;   // 256-bit key

/**
 * Derives a 32-byte encryption key from the raw hex master key env variable.
 * Throws clearly if the key is missing or malformed.
 *
 * @returns {Buffer} 32-byte key buffer
 */
function getMasterKey() {
  const hexKey = process.env.MASTER_ENCRYPTION_KEY;
  if (!hexKey) {
    throw new Error(
      'MASTER_ENCRYPTION_KEY is not set. ' +
      'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
    );
  }
  if (hexKey.length !== 64) {
    throw new Error(
      `MASTER_ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes). Got ${hexKey.length} chars.`
    );
  }
  return Buffer.from(hexKey, 'hex');
}

/**
 * Encrypts a UTF-8 plaintext string using AES-256-GCM.
 *
 * @param {string} plaintext - Data to encrypt
 * @returns {{ iv: string, authTag: string, ciphertext: string }}
 *   All fields are hex-encoded strings, safe for JSON storage.
 */
function encrypt(plaintext) {
  const key = getMasterKey();
  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });

  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);

  const authTag = cipher.getAuthTag();

  return {
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
    ciphertext: encrypted.toString('hex'),
  };
}

/**
 * Decrypts an AES-256-GCM encrypted payload.
 *
 * @param {{ iv: string, authTag: string, ciphertext: string }} payload
 * @returns {string} Decrypted UTF-8 plaintext
 * @throws {Error} If authentication fails (tampered data)
 */
function decrypt({ iv, authTag, ciphertext }) {
  if (!iv || !authTag || !ciphertext) {
    throw new Error('decrypt: payload must contain iv, authTag, and ciphertext');
  }

  const key = getMasterKey();

  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    key,
    Buffer.from(iv, 'hex'),
    { authTagLength: AUTH_TAG_LENGTH }
  );

  decipher.setAuthTag(Buffer.from(authTag, 'hex'));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(ciphertext, 'hex')),
    decipher.final(),
  ]);

  return decrypted.toString('utf8');
}

/**
 * Generates a new AES-256-GCM master key as a hex string.
 * Useful for initial setup scripts.
 *
 * @returns {string} 64-character hex string
 */
function generateMasterKey() {
  return crypto.randomBytes(KEY_BYTE_LENGTH).toString('hex');
}

module.exports = { encrypt, decrypt, generateMasterKey };
