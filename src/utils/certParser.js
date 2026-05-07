'use strict';

const crypto = require('crypto');

/**
 * Parses a PEM-encoded X.509 certificate and extracts useful metadata.
 * Uses Node.js built-in crypto.X509Certificate (available since Node 15.6).
 */

/**
 * Parse a PEM certificate string into a structured metadata object.
 *
 * @param {string} pemCert - PEM-encoded certificate string
 * @returns {{
 *   commonName: string,
 *   subjectAltNames: string[],
 *   validFrom: Date,
 *   validTo: Date,
 *   daysUntilExpiry: number,
 *   isExpired: boolean,
 *   issuer: string,
 *   serialNumber: string,
 *   fingerprint: string
 * }}
 */
function parseCertificate(pemCert) {
  if (!pemCert || typeof pemCert !== 'string') {
    throw new Error('parseCertificate: pemCert must be a non-empty string');
  }

  const x509 = new crypto.X509Certificate(pemCert);

  // ── Extract Common Name from subject ─────────────────────────────────────
  const subjectLines = x509.subject.split('\n');
  const cnLine = subjectLines.find((l) => l.startsWith('CN='));
  const commonName = cnLine ? cnLine.replace('CN=', '').trim() : '';

  // ── Extract SANs ─────────────────────────────────────────────────────────
  // x509.subjectAltName is a comma-separated string like:
  //   "DNS:example.com, DNS:www.example.com, IP Address:1.2.3.4"
  const subjectAltNames = x509.subjectAltName
    ? x509.subjectAltName
        .split(', ')
        .filter((entry) => entry.startsWith('DNS:'))
        .map((entry) => entry.replace('DNS:', '').trim())
    : [];

  // ── Dates ────────────────────────────────────────────────────────────────
  const validFrom = new Date(x509.validFrom);
  const validTo = new Date(x509.validTo);
  const now = new Date();
  const msPerDay = 1000 * 60 * 60 * 24;
  const daysUntilExpiry = Math.floor((validTo - now) / msPerDay);
  const isExpired = daysUntilExpiry < 0;

  // ── Issuer ───────────────────────────────────────────────────────────────
  const issuerLines = x509.issuer.split('\n');
  const issuerCN = issuerLines.find((l) => l.startsWith('CN='));
  const issuer = issuerCN ? issuerCN.replace('CN=', '').trim() : x509.issuer;

  return {
    commonName,
    subjectAltNames,
    validFrom,
    validTo,
    daysUntilExpiry,
    isExpired,
    issuer,
    serialNumber: x509.serialNumber,
    fingerprint: x509.fingerprint256,
  };
}

/**
 * Checks whether a certificate needs renewal based on a threshold in days.
 *
 * @param {string} pemCert - PEM certificate string
 * @param {number} [thresholdDays=30] - Renew if expiry is within this many days
 * @returns {{ needsRenewal: boolean, daysUntilExpiry: number }}
 */
function checkRenewalNeeded(pemCert, thresholdDays = 30) {
  const { daysUntilExpiry, isExpired } = parseCertificate(pemCert);
  const needsRenewal = isExpired || daysUntilExpiry <= thresholdDays;
  return { needsRenewal, daysUntilExpiry };
}

/**
 * Extract just the expiry date from a PEM cert (lightweight check).
 *
 * @param {string} pemCert
 * @returns {Date}
 */
function getExpiryDate(pemCert) {
  const x509 = new crypto.X509Certificate(pemCert);
  return new Date(x509.validTo);
}

module.exports = { parseCertificate, checkRenewalNeeded, getExpiryDate };
