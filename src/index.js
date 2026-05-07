'use strict';

/**
 * Application Entry Point
 *
 * Bootstraps the SSL Certificate Manager:
 *   1. Load environment variables
 *   2. Validate required config
 *   3. Start the Express HTTP server
 *   4. Start the auto-renewal cron scheduler
 *   5. Handle graceful shutdown
 */

// Load .env FIRST, before any other requires
require('dotenv').config();

const logger = require('./utils/logger');
const app = require('./api/server');
const { startRenewalScheduler } = require('./scheduler/renewalScheduler');

// ── Configuration ────────────────────────────────────────────────────────────
const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';

// ── Startup validation ───────────────────────────────────────────────────────
function validateConfig() {
  const required = ['MASTER_ENCRYPTION_KEY', 'ACME_ACCOUNT_EMAIL'];
  const missing = required.filter((key) => !process.env[key]);

  if (missing.length > 0) {
    logger.error('Missing required environment variables', { missing });
    logger.error(
      'Copy .env.example to .env and fill in the required values, then restart.'
    );
    process.exit(1);
  }

  // Warn if still on staging in production
  if (
    process.env.NODE_ENV === 'production' &&
    process.env.ACME_ENVIRONMENT !== 'production'
  ) {
    logger.warn(
      '⚠️  NODE_ENV is "production" but ACME_ENVIRONMENT is not "production". ' +
      'Certificates will be issued by the Let\'s Encrypt STAGING server ' +
      '(not browser-trusted). Set ACME_ENVIRONMENT=production when ready.'
    );
  }
}

// ── Graceful shutdown ────────────────────────────────────────────────────────
let renewalTask = null;
let httpServer = null;

function shutdown(signal) {
  logger.info(`Received ${signal} — shutting down gracefully...`);

  if (renewalTask) {
    renewalTask.stop();
    logger.info('Renewal scheduler stopped');
  }

  if (httpServer) {
    httpServer.close(() => {
      logger.info('HTTP server closed');
      process.exit(0);
    });

    // Force close after 10 seconds
    setTimeout(() => {
      logger.warn('Forcing shutdown after timeout');
      process.exit(1);
    }, 10000);
  } else {
    process.exit(0);
  }
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// ── Uncaught error handlers ──────────────────────────────────────────────────
process.on('uncaughtException', (err) => {
  logger.error('Uncaught exception — shutting down', { error: err.message, stack: err.stack });
  process.exit(1);
});

process.on('unhandledRejection', (reason) => {
  logger.error('Unhandled promise rejection', { reason: String(reason) });
  process.exit(1);
});

// ── Bootstrap ────────────────────────────────────────────────────────────────
async function bootstrap() {
  logger.info('===========================================');
  logger.info('   SSL Certificate Manager — Starting Up  ');
  logger.info('===========================================');

  // 1. Validate configuration
  validateConfig();

  // 2. Start HTTP server
  httpServer = app.listen(PORT, HOST, () => {
    logger.info(`HTTP server listening`, {
      host: HOST,
      port: PORT,
      environment: process.env.NODE_ENV || 'development',
      acmeEnvironment: process.env.ACME_ENVIRONMENT || 'staging',
    });
    logger.info(`Health check: http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}/health`);
    logger.info(`API base:     http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}/api/certificates`);
  });

  // 3. Start auto-renewal scheduler
  try {
    renewalTask = startRenewalScheduler();
  } catch (err) {
    logger.error('Failed to start renewal scheduler', { error: err.message });
    // Don't crash — scheduler failure shouldn't kill the API server
  }

  logger.info('SSL Certificate Manager is ready ✓');
}

bootstrap();
