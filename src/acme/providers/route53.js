'use strict';

/**
 * AWS Route53 DNS API Adapter
 *
 * Used by the DNS-01 challenge handler to create/delete TXT records.
 *
 * Required environment variables:
 *   AWS_ACCESS_KEY_ID        — AWS credentials
 *   AWS_SECRET_ACCESS_KEY    — AWS credentials
 *   AWS_REGION               — e.g. "us-east-1"
 *   ROUTE53_HOSTED_ZONE_ID   — Route53 Hosted Zone ID (e.g. Z1234ABCDE5678)
 *
 * IAM permissions required:
 *   route53:ChangeResourceRecordSets
 *   route53:ListResourceRecordSets
 */

const {
  Route53Client,
  ChangeResourceRecordSetsCommand,
  ListResourceRecordSetsCommand,
} = require('@aws-sdk/client-route-53');

const logger = require('../../utils/logger');

// ── Route53 Client ───────────────────────────────────────────────────────────
function getRoute53Client() {
  return new Route53Client({
    region: process.env.AWS_REGION || 'us-east-1',
    credentials: {
      accessKeyId: process.env.AWS_ACCESS_KEY_ID,
      secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
    },
  });
}

function getHostedZoneId() {
  const zoneId = process.env.ROUTE53_HOSTED_ZONE_ID;
  if (!zoneId) {
    throw new Error('ROUTE53_HOSTED_ZONE_ID environment variable is not set.');
  }
  return zoneId;
}

/**
 * Wait for Route53 change to propagate across all nameservers.
 * Route53 changes propagate within ~60s globally.
 *
 * @param {string} changeId - The ChangeInfo.Id from ChangeResourceRecordSets
 * @param {Route53Client} client
 */
async function waitForChangeSync(changeId, client) {
  // Simple poll — production code can use waitUntilResourceRecordSetsChanged
  const { waitUntilResourceRecordSetsChanged } = require('@aws-sdk/client-route-53');
  try {
    await waitUntilResourceRecordSetsChanged(
      { client, maxWaitTime: 120 },
      { Id: changeId }
    );
    logger.info('Route53 change propagated', { changeId });
  } catch (err) {
    logger.warn('Route53 propagation wait exceeded; continuing anyway', {
      changeId,
      error: err.message,
    });
  }
}

/**
 * Create a DNS TXT record in Route53 using an UPSERT change.
 *
 * @param {string} recordName - e.g. "_acme-challenge.example.com"
 * @param {string} txtValue   - The base64url-encoded SHA-256 key authorization
 * @returns {Promise<void>}
 */
async function createTxtRecord(recordName, txtValue) {
  const client = getRoute53Client();
  const hostedZoneId = getHostedZoneId();

  // Ensure record name ends with a dot (Route53 FQDN requirement)
  const fqdn = recordName.endsWith('.') ? recordName : `${recordName}.`;

  const command = new ChangeResourceRecordSetsCommand({
    HostedZoneId: hostedZoneId,
    ChangeBatch: {
      Comment: 'ACME DNS-01 challenge - certificate validation',
      Changes: [
        {
          Action: 'UPSERT',
          ResourceRecordSet: {
            Name: fqdn,
            Type: 'TXT',
            TTL: 60,
            ResourceRecords: [{ Value: `"${txtValue}"` }],
          },
        },
      ],
    },
  });

  const response = await client.send(command);
  const changeId = response.ChangeInfo.Id;

  logger.info('Route53 TXT record UPSERT submitted', { fqdn, changeId });

  // Wait for change to sync before the ACME server verifies
  await waitForChangeSync(changeId, client);
}

/**
 * Delete a DNS TXT record from Route53.
 *
 * @param {string} recordName
 * @param {string} txtValue
 * @returns {Promise<void>}
 */
async function deleteTxtRecord(recordName, txtValue) {
  const client = getRoute53Client();
  const hostedZoneId = getHostedZoneId();
  const fqdn = recordName.endsWith('.') ? recordName : `${recordName}.`;

  // First, verify the record still exists
  const listCommand = new ListResourceRecordSetsCommand({
    HostedZoneId: hostedZoneId,
    StartRecordName: fqdn,
    StartRecordType: 'TXT',
    MaxItems: '1',
  });

  const listResponse = await client.send(listCommand);
  const existing = listResponse.ResourceRecordSets?.find(
    (r) => r.Name === fqdn && r.Type === 'TXT'
  );

  if (!existing) {
    logger.warn('Route53 TXT record not found for deletion', { fqdn });
    return;
  }

  const deleteCommand = new ChangeResourceRecordSetsCommand({
    HostedZoneId: hostedZoneId,
    ChangeBatch: {
      Comment: 'ACME DNS-01 challenge - cleanup after validation',
      Changes: [
        {
          Action: 'DELETE',
          ResourceRecordSet: {
            Name: fqdn,
            Type: 'TXT',
            TTL: existing.TTL,
            ResourceRecords: [{ Value: `"${txtValue}"` }],
          },
        },
      ],
    },
  });

  const response = await client.send(deleteCommand);
  logger.info('Route53 TXT record deleted', { fqdn, changeId: response.ChangeInfo.Id });
}

module.exports = { createTxtRecord, deleteTxtRecord };
