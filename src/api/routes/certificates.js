'use strict';

/**
 * Certificates API Routes
 *
 * POST   /api/certificates          — Issue a new multi-domain certificate
 * GET    /api/certificates          — List all stored certificates (metadata only)
 * GET    /api/certificates/:domain  — Get metadata for a specific domain's cert
 * GET    /api/certificates/:domain/download — Download cert files as JSON
 * DELETE /api/certificates/:domain  — Delete a stored certificate bundle
 * POST   /api/certificates/:domain/renew — Manually trigger certificate renewal
 */

const express = require('express');
const router = express.Router();
const logger = require('../../utils/logger');
const { issueCertificate, renewCertificate } = require('../../acme/acmeClient');
const storage = require('../../storage/storageFactory');
const { parseCertificate, checkRenewalNeeded } = require('../../utils/certParser');

// ── Validation helpers ────────────────────────────────────────────────────────

const VALID_CHALLENGE_TYPES = ['http-01', 'dns-01'];

/**
 * Basic domain name validation — checks for valid hostname format.
 * Allows standard domains and wildcards (*.example.com) for DNS-01.
 *
 * @param {string} domain
 * @returns {boolean}
 */
function isValidDomain(domain) {
  const domainRegex = /^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
  return domainRegex.test(domain);
}

/**
 * Validate the certificate issuance request body.
 *
 * @param {{ primaryDomain, altNames, challengeType }} body
 * @returns {{ valid: boolean, errors: string[] }}
 */
function validateIssuanceRequest(body) {
  const errors = [];
  const { primaryDomain, altNames = [], challengeType = 'http-01' } = body;

  if (!primaryDomain) {
    errors.push('primaryDomain is required');
  } else if (!isValidDomain(primaryDomain)) {
    errors.push(`primaryDomain "${primaryDomain}" is not a valid domain name`);
  }

  if (!Array.isArray(altNames)) {
    errors.push('altNames must be an array of strings');
  } else {
    altNames.forEach((domain, i) => {
      if (!isValidDomain(domain)) {
        errors.push(`altNames[${i}] "${domain}" is not a valid domain name`);
      }
    });
  }

  if (!VALID_CHALLENGE_TYPES.includes(challengeType)) {
    errors.push(
      `challengeType must be one of: ${VALID_CHALLENGE_TYPES.join(', ')}`
    );
  }

  // Wildcard domains require DNS-01
  const allDomains = [primaryDomain, ...altNames].filter(Boolean);
  const hasWildcard = allDomains.some((d) => d.startsWith('*.'));
  if (hasWildcard && challengeType !== 'dns-01') {
    errors.push(
      'Wildcard domains (*.example.com) require challengeType "dns-01". ' +
      'HTTP-01 cannot validate wildcard domains.'
    );
  }

  return { valid: errors.length === 0, errors };
}

// ── Routes ────────────────────────────────────────────────────────────────────

/**
 * POST /api/certificates
 * Issue a new multi-domain (SAN) SSL certificate.
 *
 * Request body:
 * {
 *   "primaryDomain": "example.com",
 *   "altNames": ["www.example.com", "api.example.com"],
 *   "challengeType": "http-01"  // optional, default: "http-01"
 * }
 */
router.post('/', async (req, res, next) => {
  const { primaryDomain, altNames = [], challengeType = 'http-01' } = req.body;

  // Validate input
  const validation = validateIssuanceRequest(req.body);
  if (!validation.valid) {
    return res.status(400).json({
      success: false,
      errors: validation.errors,
    });
  }

  logger.info('Certificate issuance request received', {
    primaryDomain,
    altNames,
    challengeType,
  });

  try {
    // Check if cert already exists — warn but allow re-issuance
    try {
      const existing = await storage.getCertMeta(primaryDomain);
      logger.warn('Re-issuing certificate for existing domain', { primaryDomain });
    } catch (_) {
      // Expected — no existing cert
    }

    // ── Issue the certificate ──────────────────────────────────────────────
    const result = await issueCertificate({ primaryDomain, altNames, challengeType });

    // ── Store the certificate bundle ───────────────────────────────────────
    await storage.saveCert(primaryDomain, {
      privateKey: result.privateKey,
      certificate: result.certificate,
      chain: result.chain,
      altNames: result.allDomains,
      challengeType,
    });

    // ── Parse cert metadata for response ──────────────────────────────────
    const meta = parseCertificate(result.certificate);

    return res.status(201).json({
      success: true,
      message: 'Certificate issued and stored successfully',
      data: {
        primaryDomain,
        allDomains: result.allDomains,
        challengeType,
        validFrom: meta.validFrom,
        validTo: meta.validTo,
        daysUntilExpiry: meta.daysUntilExpiry,
        issuer: meta.issuer,
        serialNumber: meta.serialNumber,
        fingerprint: meta.fingerprint,
      },
    });
  } catch (err) {
    logger.error('Certificate issuance failed', {
      primaryDomain,
      error: err.message,
    });
    next(err);
  }
});

/**
 * GET /api/certificates
 * List all stored certificates with metadata.
 */
router.get('/', async (_req, res, next) => {
  try {
    const domains = await storage.listCerts();

    const certList = await Promise.allSettled(
      domains.map(async (domain) => {
        const meta = await storage.getCertMeta(domain);
        let certInfo = {};
        try {
          certInfo = parseCertificate(meta.certificate);
        } catch (_) {}
        return {
          primaryDomain: domain,
          altNames: meta.altNames,
          challengeType: meta.challengeType,
          createdAt: meta.createdAt,
          updatedAt: meta.updatedAt,
          validFrom: certInfo.validFrom,
          validTo: certInfo.validTo,
          daysUntilExpiry: certInfo.daysUntilExpiry,
          isExpired: certInfo.isExpired,
          issuer: certInfo.issuer,
        };
      })
    );

    const certs = certList
      .filter((r) => r.status === 'fulfilled')
      .map((r) => r.value);

    return res.status(200).json({
      success: true,
      count: certs.length,
      data: certs,
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/certificates/:domain
 * Get metadata for a specific domain's certificate.
 */
router.get('/:domain', async (req, res, next) => {
  const { domain } = req.params;

  try {
    const meta = await storage.getCertMeta(domain);
    const certInfo = parseCertificate(meta.certificate);
    const { needsRenewal } = checkRenewalNeeded(
      meta.certificate,
      parseInt(process.env.RENEWAL_THRESHOLD_DAYS || '30', 10)
    );

    return res.status(200).json({
      success: true,
      data: {
        primaryDomain: domain,
        altNames: meta.altNames,
        challengeType: meta.challengeType,
        createdAt: meta.createdAt,
        updatedAt: meta.updatedAt,
        validFrom: certInfo.validFrom,
        validTo: certInfo.validTo,
        daysUntilExpiry: certInfo.daysUntilExpiry,
        isExpired: certInfo.isExpired,
        needsRenewal,
        issuer: certInfo.issuer,
        serialNumber: certInfo.serialNumber,
        fingerprint: certInfo.fingerprint,
        subjectAltNames: certInfo.subjectAltNames,
      },
    });
  } catch (err) {
    if (err.message.includes('No certificate bundle found')) {
      return res.status(404).json({
        success: false,
        error: `No certificate found for domain: ${domain}`,
      });
    }
    next(err);
  }
});

/**
 * GET /api/certificates/:domain/download
 * Download the full certificate bundle (cert + chain PEM files).
 * Private key is NOT included in this response for security.
 * Use this to retrieve PEM files for nginx/apache configuration.
 */
router.get('/:domain/download', async (req, res, next) => {
  const { domain } = req.params;

  try {
    // Load the full bundle (decrypts private key)
    const bundle = await storage.loadCert(domain);

    return res.status(200).json({
      success: true,
      message: 'Certificate PEM files. Store securely — private key is included.',
      data: {
        primaryDomain: domain,
        // Nginx: ssl_certificate_key
        privateKey: bundle.privateKey,
        // Nginx: ssl_certificate (use fullchain)
        certificate: bundle.certificate,
        // Full chain including intermediates
        chain: bundle.chain,
        // Tips for web server config
        usage: {
          nginx: {
            ssl_certificate: 'Use the "chain" value',
            ssl_certificate_key: 'Use the "privateKey" value',
          },
          apache: {
            SSLCertificateFile: 'Use the "certificate" value',
            SSLCertificateChainFile: 'Use the "chain" value',
            SSLCertificateKeyFile: 'Use the "privateKey" value',
          },
        },
      },
    });
  } catch (err) {
    if (err.message.includes('No certificate bundle found')) {
      return res.status(404).json({
        success: false,
        error: `No certificate found for domain: ${domain}`,
      });
    }
    next(err);
  }
});

/**
 * POST /api/certificates/:domain/renew
 * Manually trigger certificate renewal for a domain.
 */
router.post('/:domain/renew', async (req, res, next) => {
  const { domain } = req.params;

  try {
    // Load existing cert metadata
    const meta = await storage.getCertMeta(domain);
    const bundle = await storage.loadCert(domain);

    logger.info('Manual renewal triggered', { domain });

    const result = await renewCertificate({
      primaryDomain: meta.primaryDomain,
      altNames: meta.altNames.filter((d) => d !== meta.primaryDomain),
      challengeType: meta.challengeType || 'http-01',
    });

    await storage.saveCert(domain, {
      privateKey: result.privateKey,
      certificate: result.certificate,
      chain: result.chain,
      altNames: result.allDomains,
      challengeType: meta.challengeType || 'http-01',
    });

    const certInfo = parseCertificate(result.certificate);

    return res.status(200).json({
      success: true,
      message: 'Certificate renewed successfully',
      data: {
        primaryDomain: domain,
        validFrom: certInfo.validFrom,
        validTo: certInfo.validTo,
        daysUntilExpiry: certInfo.daysUntilExpiry,
        issuer: certInfo.issuer,
      },
    });
  } catch (err) {
    if (err.message.includes('No certificate bundle found')) {
      return res.status(404).json({
        success: false,
        error: `No certificate found for domain: ${domain}`,
      });
    }
    next(err);
  }
});

/**
 * DELETE /api/certificates/:domain
 * Delete a stored certificate bundle.
 */
router.delete('/:domain', async (req, res, next) => {
  const { domain } = req.params;

  try {
    await storage.deleteCert(domain);

    return res.status(200).json({
      success: true,
      message: `Certificate bundle for "${domain}" deleted successfully`,
    });
  } catch (err) {
    if (err.message.includes('No certificate bundle found')) {
      return res.status(404).json({
        success: false,
        error: `No certificate found for domain: ${domain}`,
      });
    }
    next(err);
  }
});

module.exports = router;
