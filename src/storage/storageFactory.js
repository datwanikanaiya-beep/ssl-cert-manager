'use strict';

const logger = require('../utils/logger');

/**
 * Storage Factory — returns the configured storage adapter.
 *
 * Currently supported backends:
 *   'fs'  — Encrypted local filesystem (default)
 *   's3'  — AWS S3 (stub — extend with @aws-sdk/client-s3)
 *
 * Set the STORAGE_BACKEND environment variable to select a backend.
 */

const SUPPORTED_BACKENDS = ['fs', 's3'];

function getStorageAdapter() {
  const backend = (process.env.STORAGE_BACKEND || 'fs').toLowerCase();

  if (!SUPPORTED_BACKENDS.includes(backend)) {
    throw new Error(
      `Unsupported STORAGE_BACKEND: "${backend}". ` +
      `Supported values: ${SUPPORTED_BACKENDS.join(', ')}`
    );
  }

  logger.info(`Using storage backend: ${backend}`);

  switch (backend) {
    case 'fs':
      return require('./fsStorage');

    case 's3':
      // ── S3 Adapter stub ──────────────────────────────────────────────────
      // To implement: install @aws-sdk/client-s3, create src/storage/s3Storage.js
      // and return it here. It must expose the same interface as fsStorage:
      //   { saveCert, loadCert, listCerts, getCertMeta, deleteCert }
      throw new Error(
        'S3 storage backend is not yet implemented. ' +
        'Create src/storage/s3Storage.js implementing the same interface as fsStorage.js.'
      );

    default:
      throw new Error(`Unknown storage backend: ${backend}`);
  }
}

// Export a singleton adapter instance
const storageAdapter = getStorageAdapter();

module.exports = storageAdapter;
