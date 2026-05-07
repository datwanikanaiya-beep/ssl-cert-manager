'use strict';

/**
 * Renewal Scheduler
 *
 * Runs a cron job (default: daily at midnight) that:
 *   1. Lists all stored certificates
 *   2. Parses each cert's expiry date
 *   3. Renews any cert expiring within RENEWAL_THRESHOLD_DAYS (default: 30)
 *
 * On successful renewal, the new cert bundle overwrites the old one in storage.
 */

const cron = require('node-cron');
const logger = require('../utils/logger');
const storage = require('../storage/storageFactory');
const { renewCertificate } = require('../acme/acmeClient');
const { checkRenewalNeeded } = require('../utils/certParser');

// ── Configuration ────────────────────────────────────────────────────────────
const RENEWAL_CRON = process.env.RENEWAL_CRON || '0 0 * * *';         // Daily at 00:00
const RENEWAL_THRESHOLD_DAYS = parseInt(
  process.env.RENEWAL_THRESHOLD_DAYS || '30', 10
);

// ── Renewal logic ────────────────────────────────────────────────────────────

/**
 * Check a single domain and renew its certificate if expiring soon.
 *
 * @param {string} domain
 * @returns {Promise<{ domain: string, action: 'renewed'|'skipped'|'error', daysLeft?: number, error?: string }>}
 */
async function checkAndRenewDomain(domain) {
  try {
    const bundle = await storage.loadCert(domain);
    const { needsRenewal, daysUntilExpiry } = checkRenewalNeeded(
      bundle.certificate,
      RENEWAL_THRESHOLD_DAYS
    );

    if (!needsRenewal) {
      logger.info('Certificate does not need renewal', { domain, daysUntilExpiry });
      return { domain, action: 'skipped', daysLeft: daysUntilExpiry };
    }

    logger.info('Initiating certificate renewal', { domain, daysUntilExpiry });

    // Re-issue the certificate with the same config
    const result = await renewCertificate({
      primaryDomain: bundle.primaryDomain,
      altNames: bundle.altNames.filter((d) => d !== bundle.primaryDomain),
      challengeType: bundle.challengeType || 'http-01',
    });

    // Overwrite the stored bundle with the new certificate
    await storage.saveCert(domain, {
      privateKey: result.privateKey,
      certificate: result.certificate,
      chain: result.chain,
      altNames: result.allDomains,
      challengeType: bundle.challengeType || 'http-01',
    });

    logger.info('Certificate renewed and saved successfully', { domain });
    return { domain, action: 'renewed', daysLeft: 90 };  // LE certs are 90 days

  } catch (err) {
    logger.error('Certificate renewal failed', { domain, error: err.message });
    return { domain, action: 'error', error: err.message };
  }
}

/**
 * Main renewal sweep — iterates all stored certs and renews as needed.
 *
 * @returns {Promise<Array>} Summary of all checked domains
 */
async function runRenewalSweep() {
  logger.info('===== Starting certificate renewal sweep =====');

  let domains;
  try {
    domains = await storage.listCerts();
  } catch (err) {
    logger.error('Failed to list certificates for renewal', { error: err.message });
    return [];
  }

  if (domains.length === 0) {
    logger.info('No certificates found in storage — nothing to renew');
    return [];
  }

  logger.info(`Checking ${domains.length} certificate(s) for renewal...`);

  const results = [];
  for (const domain of domains) {
    const result = await checkAndRenewDomain(domain);
    results.push(result);
  }

  // Log summary
  const renewed = results.filter((r) => r.action === 'renewed');
  const skipped = results.filter((r) => r.action === 'skipped');
  const errors = results.filter((r) => r.action === 'error');

  logger.info('===== Renewal sweep complete =====', {
    total: results.length,
    renewed: renewed.length,
    skipped: skipped.length,
    errors: errors.length,
    errorDomains: errors.map((e) => e.domain),
  });

  return results;
}

// ── Scheduler startup ────────────────────────────────────────────────────────

/**
 * Start the renewal cron job.
 * Call this once on application startup.
 *
 * @returns {cron.ScheduledTask} The cron task (call .stop() to cancel)
 */
function startRenewalScheduler() {
  if (!cron.validate(RENEWAL_CRON)) {
    throw new Error(
      `Invalid RENEWAL_CRON expression: "${RENEWAL_CRON}". ` +
      'Use standard cron format, e.g. "0 0 * * *" for daily at midnight.'
    );
  }

  logger.info(`Renewal scheduler started`, {
    cronExpression: RENEWAL_CRON,
    thresholdDays: RENEWAL_THRESHOLD_DAYS,
  });

  const task = cron.schedule(RENEWAL_CRON, async () => {
    try {
      await runRenewalSweep();
    } catch (err) {
      logger.error('Unexpected error in renewal sweep', { error: err.message });
    }
  });

  return task;
}

module.exports = { startRenewalScheduler, runRenewalSweep, checkAndRenewDomain };
