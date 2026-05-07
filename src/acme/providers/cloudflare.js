'use strict';

/**
 * Cloudflare DNS API v4 Adapter
 *
 * Used by the DNS-01 challenge handler to create/delete TXT records.
 *
 * Required environment variables:
 *   CLOUDFLARE_API_TOKEN  — Cloudflare API token with Zone:DNS:Edit permission
 *   CLOUDFLARE_ZONE_ID    — (Optional) Zone ID. If not set, it will be looked up
 *                           by matching the domain name.
 *
 * Cloudflare API docs: https://developers.cloudflare.com/api/
 */

const axios = require('axios');
const logger = require('../../utils/logger');

const CF_API_BASE = 'https://api.cloudflare.com/client/v4';

// ── HTTP client ──────────────────────────────────────────────────────────────
function getCfClient() {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!token) {
    throw new Error('CLOUDFLARE_API_TOKEN environment variable is not set.');
  }

  return axios.create({
    baseURL: CF_API_BASE,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    timeout: 15000,
  });
}

/**
 * Resolve the Cloudflare Zone ID for a given fully-qualified record name.
 * Walks up the domain hierarchy to find the zone: e.g.
 *   _acme-challenge.sub.example.com → tries example.com, sub.example.com
 *
 * @param {object} client - Axios instance
 * @param {string} recordName - e.g. "_acme-challenge.example.com"
 * @returns {Promise<string>} Cloudflare zone ID
 */
async function resolveZoneId(client, recordName) {
  // Use explicit zone ID if configured
  if (process.env.CLOUDFLARE_ZONE_ID) {
    return process.env.CLOUDFLARE_ZONE_ID;
  }

  // Strip leading _acme-challenge. prefix to get the plain domain
  const domain = recordName.replace(/^_acme-challenge\./, '');

  // Walk up: example.com, then parent domains
  const parts = domain.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const candidate = parts.slice(i).join('.');
    try {
      const res = await client.get('/zones', { params: { name: candidate } });
      if (res.data.success && res.data.result.length > 0) {
        const zoneId = res.data.result[0].id;
        logger.info(`Resolved Cloudflare zone ID: ${zoneId} for ${candidate}`);
        return zoneId;
      }
    } catch (_) {
      // try next level
    }
  }

  throw new Error(
    `Could not resolve Cloudflare zone ID for record: ${recordName}. ` +
    'Set CLOUDFLARE_ZONE_ID explicitly or ensure the zone exists in your account.'
  );
}

/**
 * Create a DNS TXT record in Cloudflare.
 *
 * @param {string} recordName - e.g. "_acme-challenge.example.com"
 * @param {string} txtValue   - The base64url-encoded SHA-256 key authorization
 * @returns {Promise<void>}
 */
async function createTxtRecord(recordName, txtValue) {
  const client = getCfClient();
  const zoneId = await resolveZoneId(client, recordName);

  const response = await client.post(`/zones/${zoneId}/dns_records`, {
    type: 'TXT',
    name: recordName,
    content: txtValue,
    ttl: 60,  // Minimum TTL for fastest propagation
  });

  if (!response.data.success) {
    throw new Error(
      `Cloudflare createTxtRecord failed: ${JSON.stringify(response.data.errors)}`
    );
  }

  logger.info('Cloudflare TXT record created', {
    recordName,
    recordId: response.data.result.id,
  });
}

/**
 * Delete a DNS TXT record from Cloudflare by name and value.
 *
 * @param {string} recordName
 * @param {string} txtValue
 * @returns {Promise<void>}
 */
async function deleteTxtRecord(recordName, txtValue) {
  const client = getCfClient();
  const zoneId = await resolveZoneId(client, recordName);

  // List records matching name and type to find the record ID
  const listRes = await client.get(`/zones/${zoneId}/dns_records`, {
    params: { type: 'TXT', name: recordName },
  });

  if (!listRes.data.success) {
    throw new Error(`Cloudflare list DNS records failed: ${JSON.stringify(listRes.data.errors)}`);
  }

  // Find the specific record matching our value
  const record = listRes.data.result.find((r) => r.content === txtValue);
  if (!record) {
    logger.warn('Cloudflare TXT record not found for deletion (may already be removed)', {
      recordName,
    });
    return;
  }

  const delRes = await client.delete(`/zones/${zoneId}/dns_records/${record.id}`);
  if (!delRes.data.success) {
    throw new Error(`Cloudflare deleteTxtRecord failed: ${JSON.stringify(delRes.data.errors)}`);
  }

  logger.info('Cloudflare TXT record deleted', { recordName, recordId: record.id });
}

module.exports = { createTxtRecord, deleteTxtRecord };
