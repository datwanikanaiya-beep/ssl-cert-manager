'use strict';

const express = require('express');
const router = express.Router();
const os = require('os');

const startTime = Date.now();

/**
 * GET /health
 *
 * Returns service health status, uptime, and environment info.
 * Useful for load balancer health checks and monitoring.
 */
router.get('/', (_req, res) => {
  const uptimeMs = Date.now() - startTime;
  const uptimeSeconds = Math.floor(uptimeMs / 1000);

  res.status(200).json({
    success: true,
    status: 'healthy',
    service: 'ssl-cert-manager',
    version: process.env.npm_package_version || '1.0.0',
    environment: process.env.NODE_ENV || 'development',
    acmeEnvironment: process.env.ACME_ENVIRONMENT || 'staging',
    uptime: {
      seconds: uptimeSeconds,
      human: formatUptime(uptimeSeconds),
    },
    system: {
      platform: os.platform(),
      arch: os.arch(),
      nodeVersion: process.version,
      freeMemoryMb: Math.round(os.freemem() / 1024 / 1024),
    },
    timestamp: new Date().toISOString(),
  });
});

/**
 * Format uptime in human-readable form: 2d 3h 15m 42s
 *
 * @param {number} totalSeconds
 * @returns {string}
 */
function formatUptime(totalSeconds) {
  const d = Math.floor(totalSeconds / 86400);
  const h = Math.floor((totalSeconds % 86400) / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  const s = totalSeconds % 60;
  return [
    d > 0 ? `${d}d` : '',
    h > 0 ? `${h}h` : '',
    m > 0 ? `${m}m` : '',
    `${s}s`,
  ]
    .filter(Boolean)
    .join(' ');
}

module.exports = router;
