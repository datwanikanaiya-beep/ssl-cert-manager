'use strict';

const fs = require('fs');
const path = require('path');
const { encrypt, decrypt } = require('./encryption');
const logger = require('../utils/logger');

// ── Resolve storage directory ────────────────────────────────────────────────
const CERT_STORAGE_DIR = process.env.CERT_STORAGE_DIR
  ? path.resolve(process.env.CERT_STORAGE_DIR)
  : path.resolve('./certs');

function ensureStorageDir() {
  if (!fs.existsSync(CERT_STORAGE_DIR)) {
    fs.mkdirSync(CERT_STORAGE_DIR, { recursive: true, mode: 0o700 });
    logger.info(`Created cert storage directory: ${CERT_STORAGE_DIR}`);
  }
}

/**
 * Sanitize a domain name for use as a filename.
 * Replaces any character that isn't alphanumeric, dot, or hyphen with underscore.
 *
 * @param {string} domain
 * @returns {string}
 */
function sanitizeDomain(domain) {
  return domain.replace(/[^a-zA-Z0-9.\-]/g, '_');
}

/**
 * Get the full path of the certificate bundle file for a domain.
 *
 * @param {string} domain
 * @returns {string}
 */
function bundlePath(domain) {
  return path.join(CERT_STORAGE_DIR, `${sanitizeDomain(domain)}.json`);
}

/**
 * Save a certificate bundle to disk.
 * The private key is AES-256-GCM encrypted; cert and chain are stored in plaintext.
 *
 * @param {string} primaryDomain - Used as the storage key / filename
 * @param {{
 *   privateKey: string,  // PEM
 *   certificate: string, // PEM (leaf cert)
 *   chain: string,       // PEM (full chain with intermediates)
 *   altNames: string[],  // All covered domains
 *   challengeType: string
 * }} certBundle
 * @returns {Promise<void>}
 */
async function saveCert(primaryDomain, certBundle) {
  ensureStorageDir();

  const { privateKey, certificate, chain, altNames, challengeType } = certBundle;

  // Encrypt the private key — never store plaintext private keys
  const encryptedPrivateKey = encrypt(privateKey);

  const storageObject = {
    version: 1,
    primaryDomain,
    altNames: altNames || [],
    challengeType: challengeType || 'http-01',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    encryptedPrivateKey,   // { iv, authTag, ciphertext }
    certificate,           // plaintext PEM — not sensitive
    chain,                 // plaintext PEM — not sensitive
  };

  const filePath = bundlePath(primaryDomain);
  fs.writeFileSync(filePath, JSON.stringify(storageObject, null, 2), {
    encoding: 'utf8',
    mode: 0o600,  // Owner read/write only
  });

  logger.info('Certificate bundle saved', { domain: primaryDomain, path: filePath });
}

/**
 * Load and decrypt a certificate bundle from disk.
 *
 * @param {string} primaryDomain
 * @returns {Promise<{
 *   primaryDomain: string,
 *   altNames: string[],
 *   challengeType: string,
 *   createdAt: string,
 *   updatedAt: string,
 *   privateKey: string,  // decrypted PEM
 *   certificate: string,
 *   chain: string
 * }>}
 * @throws {Error} If bundle file does not exist or decryption fails
 */
async function loadCert(primaryDomain) {
  const filePath = bundlePath(primaryDomain);

  if (!fs.existsSync(filePath)) {
    throw new Error(`No certificate bundle found for domain: ${primaryDomain}`);
  }

  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));

  // Decrypt the private key
  const privateKey = decrypt(raw.encryptedPrivateKey);

  return {
    primaryDomain: raw.primaryDomain,
    altNames: raw.altNames,
    challengeType: raw.challengeType,
    createdAt: raw.createdAt,
    updatedAt: raw.updatedAt,
    privateKey,
    certificate: raw.certificate,
    chain: raw.chain,
  };
}

/**
 * List all stored certificate domains.
 *
 * @returns {Promise<string[]>} Array of primary domain names
 */
async function listCerts() {
  ensureStorageDir();

  const files = fs.readdirSync(CERT_STORAGE_DIR).filter((f) => f.endsWith('.json'));

  const domains = [];
  for (const file of files) {
    try {
      const raw = JSON.parse(
        fs.readFileSync(path.join(CERT_STORAGE_DIR, file), 'utf8')
      );
      domains.push(raw.primaryDomain);
    } catch (err) {
      logger.warn(`Skipping malformed bundle file: ${file}`, { error: err.message });
    }
  }

  return domains;
}

/**
 * Get cert metadata without decrypting the private key.
 * Used for listing / status endpoints.
 *
 * @param {string} primaryDomain
 * @returns {Promise<object>}
 */
async function getCertMeta(primaryDomain) {
  const filePath = bundlePath(primaryDomain);

  if (!fs.existsSync(filePath)) {
    throw new Error(`No certificate bundle found for domain: ${primaryDomain}`);
  }

  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const { encryptedPrivateKey, ...meta } = raw; // strip encrypted key from response
  return meta;
}

/**
 * Delete a stored certificate bundle.
 *
 * @param {string} primaryDomain
 * @returns {Promise<void>}
 */
async function deleteCert(primaryDomain) {
  const filePath = bundlePath(primaryDomain);

  if (!fs.existsSync(filePath)) {
    throw new Error(`No certificate bundle found for domain: ${primaryDomain}`);
  }

  fs.unlinkSync(filePath);
  logger.info('Certificate bundle deleted', { domain: primaryDomain });
}

module.exports = { saveCert, loadCert, listCerts, getCertMeta, deleteCert };
