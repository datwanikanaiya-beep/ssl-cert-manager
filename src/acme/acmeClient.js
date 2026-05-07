'use strict';

/**
 * ACME Client — Core Certificate Orchestrator
 *
 * Manages the full Let's Encrypt ACME (RFC 8555) lifecycle:
 *   1. Create or load a persistent ACME account key
 *   2. Create an ACME account (or recover existing one)
 *   3. Place a certificate order for primary + SAN domains
 *   4. Handle HTTP-01 or DNS-01 challenges per domain
 *   5. Finalize the order and download the signed certificate
 *   6. Return { privateKey, certificate, chain } PEM strings
 *
 * This module is intentionally stateless with respect to storage —
 * all persistence is handled by the caller (via storageFactory).
 */

const acme = require('acme-client');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const logger = require('../utils/logger');
const { encrypt, decrypt } = require('../storage/encryption');

// ── ACME Directory URLs ──────────────────────────────────────────────────────
const ACME_DIRECTORIES = {
  staging: acme.directory.letsencrypt.staging,
  production: acme.directory.letsencrypt.production,
};

// ── Account key storage path ─────────────────────────────────────────────────
const CERT_STORAGE_DIR = process.env.CERT_STORAGE_DIR
  ? path.resolve(process.env.CERT_STORAGE_DIR)
  : path.resolve('./certs');

const ACCOUNT_KEY_PATH = path.join(CERT_STORAGE_DIR, '.acme-account.key.enc');

// ── Account key management ───────────────────────────────────────────────────

/**
 * Load the persisted ACME account private key, or generate and save a new one.
 * The key is AES-256-GCM encrypted at rest.
 *
 * @returns {Promise<Buffer>} PEM-encoded ECDSA P-384 private key
 */
async function getOrCreateAccountKey() {
  if (!fs.existsSync(CERT_STORAGE_DIR)) {
    fs.mkdirSync(CERT_STORAGE_DIR, { recursive: true, mode: 0o700 });
  }

  if (fs.existsSync(ACCOUNT_KEY_PATH)) {
    // Load and decrypt existing account key
    try {
      const encrypted = JSON.parse(fs.readFileSync(ACCOUNT_KEY_PATH, 'utf8'));
      const pem = decrypt(encrypted);
      logger.info('Loaded existing ACME account key');
      return Buffer.from(pem);
    } catch (err) {
      logger.warn('Failed to load ACME account key, generating new one', {
        error: err.message,
      });
    }
  }

  // Generate new ECDSA P-384 account key
  logger.info('Generating new ACME account key (ECDSA P-384)...');
  const accountKey = await acme.crypto.createPrivateKey();

  // Encrypt and persist
  const encrypted = encrypt(accountKey.toString());
  fs.writeFileSync(ACCOUNT_KEY_PATH, JSON.stringify(encrypted), {
    encoding: 'utf8',
    mode: 0o600,
  });

  logger.info('New ACME account key generated and saved');
  return accountKey;
}

// ── ACME Client factory ──────────────────────────────────────────────────────

/**
 * Create and initialize the acme-client instance with a registered account.
 *
 * @returns {Promise<acme.Client>}
 */
async function createAcmeClient() {
  const env = (process.env.ACME_ENVIRONMENT || 'staging').toLowerCase();
  const directoryUrl = ACME_DIRECTORIES[env];

  if (!directoryUrl) {
    throw new Error(
      `Invalid ACME_ENVIRONMENT: "${env}". Must be "staging" or "production".`
    );
  }

  const email = process.env.ACME_ACCOUNT_EMAIL;
  if (!email) {
    throw new Error('ACME_ACCOUNT_EMAIL environment variable is required.');
  }

  const accountKey = await getOrCreateAccountKey();

  const client = new acme.Client({
    directoryUrl,
    accountKey,
  });

  // Register or recover the ACME account
  await client.createAccount({
    termsOfServiceAgreed: true,
    contact: [`mailto:${email}`],
  });

  logger.info(`ACME client initialized`, { environment: env, email });
  return client;
}

// ── Certificate signing request ──────────────────────────────────────────────

/**
 * Generate a CSR for the given domains.
 *
 * @param {string} primaryDomain
 * @param {string[]} altNames - All domains including primaryDomain
 * @returns {Promise<{ privateKey: Buffer, csr: Buffer }>}
 */
async function generateCsr(primaryDomain, altNames) {
  const [privateKey, csr] = await acme.crypto.createCsr({
    commonName: primaryDomain,
    altNames: altNames.length > 0 ? altNames : [primaryDomain],
  });

  return { privateKey, csr };
}

// ── Challenge handler selection ──────────────────────────────────────────────

/**
 * Returns the acme-client challenge handlers for the configured challenge type.
 *
 * @param {string} challengeType - 'http-01' or 'dns-01'
 * @returns {{ challengeCreateFn: Function, challengeRemoveFn: Function }}
 */
function getChallengeHandlers(challengeType) {
  switch (challengeType) {
    case 'http-01': {
      const { getChallengeHandlers } = require('./challenges/http01');
      return getChallengeHandlers();
    }
    case 'dns-01': {
      const { getChallengeHandlers } = require('./challenges/dns01');
      return getChallengeHandlers();
    }
    default:
      throw new Error(
        `Unsupported challenge type: "${challengeType}". Use "http-01" or "dns-01".`
      );
  }
}

// ── Main certificate issuance flow ───────────────────────────────────────────

/**
 * Request a new multi-domain (SAN) SSL certificate from Let's Encrypt.
 *
 * This function:
 *   1. Generates a CSR with all provided domains as SANs
 *   2. Places an ACME order
 *   3. Completes the appropriate challenge type for each domain
 *   4. Finalizes the order and downloads the certificate chain
 *
 * @param {{
 *   primaryDomain: string,
 *   altNames: string[],   // Additional domains beyond primaryDomain
 *   challengeType: 'http-01' | 'dns-01'
 * }} options
 *
 * @returns {Promise<{
 *   privateKey: string,  // PEM
 *   certificate: string, // PEM leaf certificate
 *   chain: string,       // PEM full certificate chain
 *   allDomains: string[] // All domains covered by the cert
 * }>}
 */
async function issueCertificate({ primaryDomain, altNames = [], challengeType }) {
  // Normalize: ensure primaryDomain is in the SANs list (deduplicated)
  const allDomains = [...new Set([primaryDomain, ...altNames])];

  logger.info('Starting certificate issuance', {
    primaryDomain,
    altNames,
    allDomains,
    challengeType,
  });

  const client = await createAcmeClient();
  const { privateKey, csr } = await generateCsr(primaryDomain, allDomains);

  logger.info('CSR generated', { primaryDomain, domainCount: allDomains.length });

  // Get challenge handlers for the selected challenge type
  const { challengeCreateFn, challengeRemoveFn } = getChallengeHandlers(challengeType);

  // ── Run the full ACME auto flow ──────────────────────────────────────────
  // acme.auto() handles:
  //   - Order creation
  //   - Authorization + challenge completion for each domain
  //   - Finalization
  //   - Certificate download
  let fullChainPem;
  try {
    fullChainPem = await client.auto({
      csr,
      email: process.env.ACME_ACCOUNT_EMAIL,
      termsOfServiceAgreed: true,
      challengePriority: [challengeType],   // Enforce our chosen challenge type
      challengeCreateFn,
      challengeRemoveFn,
    });
  } catch (err) {
    logger.error('ACME certificate issuance failed', {
      primaryDomain,
      error: err.message,
      stack: err.stack,
    });
    throw err;
  }

  // ── Split full chain into leaf cert + intermediates ──────────────────────
  // acme-client returns the full chain PEM (leaf + intermediates).
  // We split on the PEM boundary to separate leaf from chain.
  const pemBlocks = fullChainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];

  if (pemBlocks.length === 0) {
    throw new Error('ACME returned empty certificate PEM');
  }

  const certificate = pemBlocks[0];       // Leaf certificate
  const chain = pemBlocks.join('\n');     // Full chain (leaf + intermediates)

  logger.info('Certificate issued successfully', {
    primaryDomain,
    allDomains,
    certPemLength: certificate.length,
  });

  return {
    privateKey: privateKey.toString(),
    certificate,
    chain,
    allDomains,
  };
}

/**
 * Renew an existing certificate.
 * Functionally identical to issuance — Let's Encrypt replaces the old cert.
 *
 * @param {{
 *   primaryDomain: string,
 *   altNames: string[],
 *   challengeType: string
 * }} certMeta
 * @returns {Promise<object>} Same structure as issueCertificate
 */
async function renewCertificate(certMeta) {
  logger.info('Renewing certificate', { primaryDomain: certMeta.primaryDomain });
  return issueCertificate(certMeta);
}

module.exports = { issueCertificate, renewCertificate, createAcmeClient };
