'use strict';

/**
 * DNS-01 Challenge Handler
 *
 * How DNS-01 works:
 *   1. ACME server issues a keyAuthorization string
 *   2. We must create a DNS TXT record at:
 *      _acme-challenge.<domain>  →  sha256(keyAuthorization) [base64url]
 *   3. After a propagation wait, we notify ACME server to verify
 *   4. After verification, we delete the TXT record
 *
 * This module delegates actual DNS API calls to a provider adapter
 * (Cloudflare or Route53) selected via DNS_PROVIDER env variable.
 */

const crypto = require('crypto');
const logger = require('../../utils/logger');

// ── Provider factory ─────────────────────────────────────────────────────────
function getDnsProvider() {
  const provider = (process.env.DNS_PROVIDER || 'cloudflare').toLowerCase();

  switch (provider) {
    case 'cloudflare':
      return require('../providers/cloudflare');
    case 'route53':
      return require('../providers/route53');
    default:
      throw new Error(
        `Unsupported DNS_PROVIDER: "${provider}". Supported: cloudflare, route53`
      );
  }
}

/**
 * Computes the DNS TXT record value from a keyAuthorization string.
 * Per RFC 8555 §8.4: SHA-256 hash, base64url-encoded (no padding).
 *
 * @param {string} keyAuthorization
 * @returns {string}
 */
function computeTxtRecordValue(keyAuthorization) {
  return crypto
    .createHash('sha256')
    .update(keyAuthorization)
    .digest('base64url');
}

/**
 * Returns the _acme-challenge DNS record name for a given domain.
 *
 * @param {string} domain - e.g. "example.com" or "sub.example.com"
 * @returns {string} e.g. "_acme-challenge.example.com"
 */
function challengeRecordName(domain) {
  return `_acme-challenge.${domain}`;
}

/**
 * Sleep helper for propagation wait.
 *
 * @param {number} ms
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ── Challenge handlers ───────────────────────────────────────────────────────

/**
 * Create the _acme-challenge TXT record via the configured DNS provider.
 * Called by acme-client as challengeCreateFn.
 *
 * @param {object} authz - Authorization object
 * @param {object} challenge - Challenge object (type: 'dns-01')
 * @param {string} keyAuthorization
 */
async function createDnsChallenge(authz, challenge, keyAuthorization) {
  if (challenge.type !== 'dns-01') {
    throw new Error(`dns01 handler received wrong challenge type: ${challenge.type}`);
  }

  const domain = authz.identifier.value;
  const recordName = challengeRecordName(domain);
  const txtValue = computeTxtRecordValue(keyAuthorization);
  const propagationWait = parseInt(process.env.DNS_PROPAGATION_WAIT || '30', 10) * 1000;

  logger.info('Creating DNS-01 TXT record', { recordName, txtValue });

  const provider = getDnsProvider();
  await provider.createTxtRecord(recordName, txtValue);

  logger.info(`Waiting ${propagationWait / 1000}s for DNS propagation...`);
  await sleep(propagationWait);

  logger.info('DNS propagation wait complete', { domain });
}

/**
 * Delete the _acme-challenge TXT record after verification.
 * Called by acme-client as challengeRemoveFn.
 *
 * @param {object} authz
 * @param {object} challenge
 * @param {string} keyAuthorization
 */
async function removeDnsChallenge(authz, challenge, keyAuthorization) {
  if (challenge.type !== 'dns-01') return;

  const domain = authz.identifier.value;
  const recordName = challengeRecordName(domain);
  const txtValue = computeTxtRecordValue(keyAuthorization);

  logger.info('Removing DNS-01 TXT record', { recordName });

  try {
    const provider = getDnsProvider();
    await provider.deleteTxtRecord(recordName, txtValue);
    logger.info('DNS-01 TXT record removed', { recordName });
  } catch (err) {
    // Log but don't throw — a stale TXT record won't break anything critical
    logger.warn('Failed to remove DNS-01 TXT record (cleanup only)', {
      recordName,
      error: err.message,
    });
  }
}

function getChallengeHandlers() {
  return {
    challengeCreateFn: createDnsChallenge,
    challengeRemoveFn: removeDnsChallenge,
  };
}

module.exports = { getChallengeHandlers, computeTxtRecordValue, challengeRecordName };
