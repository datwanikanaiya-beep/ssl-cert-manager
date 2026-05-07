'use strict';

/**
 * Unit tests for AES-256-GCM encryption module
 */

const { encrypt, decrypt, generateMasterKey } = require('../../src/storage/encryption');

describe('encryption.js', () => {
  // Set up a valid master key before each test
  beforeEach(() => {
    process.env.MASTER_ENCRYPTION_KEY = generateMasterKey();
  });

  afterEach(() => {
    delete process.env.MASTER_ENCRYPTION_KEY;
  });

  // ── generateMasterKey ────────────────────────────────────────────────────
  describe('generateMasterKey()', () => {
    it('should return a 64-character hex string', () => {
      const key = generateMasterKey();
      expect(key).toHaveLength(64);
      expect(key).toMatch(/^[0-9a-f]{64}$/);
    });

    it('should return different keys on each call', () => {
      const key1 = generateMasterKey();
      const key2 = generateMasterKey();
      expect(key1).not.toBe(key2);
    });
  });

  // ── encrypt / decrypt roundtrip ──────────────────────────────────────────
  describe('encrypt() + decrypt()', () => {
    it('should encrypt and decrypt a simple string', () => {
      const plaintext = 'Hello, World!';
      const payload = encrypt(plaintext);
      const result = decrypt(payload);
      expect(result).toBe(plaintext);
    });

    it('should encrypt and decrypt a PEM private key (multi-line)', () => {
      const fakePem = `-----BEGIN EC PRIVATE KEY-----
MHQCAQEEIFakeKeyDataHereForTestingPurposesOnly1234567890ABCDEF
oAoGCCqGSM49AwEHoWQDYgAEFakePublicKeyDataHere1234567890ABCDEF
-----END EC PRIVATE KEY-----`;
      const payload = encrypt(fakePem);
      const result = decrypt(payload);
      expect(result).toBe(fakePem);
    });

    it('should produce a different ciphertext on each encryption (unique IVs)', () => {
      const plaintext = 'same plaintext';
      const payload1 = encrypt(plaintext);
      const payload2 = encrypt(plaintext);
      expect(payload1.ciphertext).not.toBe(payload2.ciphertext);
      expect(payload1.iv).not.toBe(payload2.iv);
    });

    it('should return hex-encoded iv, authTag, and ciphertext', () => {
      const payload = encrypt('test data');
      expect(payload).toHaveProperty('iv');
      expect(payload).toHaveProperty('authTag');
      expect(payload).toHaveProperty('ciphertext');
      expect(payload.iv).toMatch(/^[0-9a-f]+$/);
      expect(payload.authTag).toMatch(/^[0-9a-f]+$/);
      expect(payload.ciphertext).toMatch(/^[0-9a-f]+$/);
    });

    it('should encrypt empty string without error', () => {
      const payload = encrypt('');
      const result = decrypt(payload);
      expect(result).toBe('');
    });

    it('should encrypt a large payload (100KB)', () => {
      const largeText = 'A'.repeat(100 * 1024);
      const payload = encrypt(largeText);
      const result = decrypt(payload);
      expect(result).toBe(largeText);
    });
  });

  // ── Tamper detection ─────────────────────────────────────────────────────
  describe('decrypt() tamper detection', () => {
    it('should throw if ciphertext is tampered', () => {
      const payload = encrypt('sensitive data');
      // Flip a character in the ciphertext
      const tampered = {
        ...payload,
        ciphertext: payload.ciphertext.replace(/.$/, 'X'),
      };
      expect(() => decrypt(tampered)).toThrow();
    });

    it('should throw if authTag is tampered', () => {
      const payload = encrypt('sensitive data');
      const tampered = {
        ...payload,
        authTag: payload.authTag.replace(/.$/, 'X'),
      };
      expect(() => decrypt(tampered)).toThrow();
    });

    it('should throw if missing required fields', () => {
      expect(() => decrypt({ iv: 'abc' })).toThrow('payload must contain iv, authTag, and ciphertext');
    });
  });

  // ── Key validation ───────────────────────────────────────────────────────
  describe('getMasterKey() validation', () => {
    it('should throw if MASTER_ENCRYPTION_KEY is not set', () => {
      delete process.env.MASTER_ENCRYPTION_KEY;
      expect(() => encrypt('test')).toThrow('MASTER_ENCRYPTION_KEY is not set');
    });

    it('should throw if MASTER_ENCRYPTION_KEY is wrong length', () => {
      process.env.MASTER_ENCRYPTION_KEY = 'tooshort';
      expect(() => encrypt('test')).toThrow('must be exactly 64 hex characters');
    });
  });
});
