'use strict';

const express = require('express');
const logger = require('../utils/logger');
const { getTokenResponse } = require('../acme/challenges/http01');

// ── App initialization ────────────────────────────────────────────────────────
const app = express();

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(express.json());

// HTTP request logger
app.use((req, _res, next) => {
  logger.info(`${req.method} ${req.path}`, {
    ip: req.ip,
    userAgent: req.get('user-agent'),
  });
  next();
});

// ── ACME HTTP-01 Challenge Route ─────────────────────────────────────────────
// This MUST be served on port 80 (or proxied from port 80) for HTTP-01 validation.
// Let's Encrypt will GET: http://<domain>/.well-known/acme-challenge/<token>
app.get('/.well-known/acme-challenge/:token', (req, res) => {
  const { token } = req.params;
  const keyAuthorization = getTokenResponse(token);

  if (!keyAuthorization) {
    logger.warn('ACME challenge token not found', { token });
    return res.status(404).send('Not Found');
  }

  logger.info('Serving ACME HTTP-01 challenge', { token });
  res.type('text/plain').send(keyAuthorization);
});

// ── Optional API Key Authentication ─────────────────────────────────────────
// Applied only to /api/* routes when API_KEY is configured
app.use('/api', (req, res, next) => {
  const configuredKey = process.env.API_KEY;

  // If no API key is configured, allow all requests (internal-only use)
  if (!configuredKey) {
    return next();
  }

  const authHeader = req.get('Authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      success: false,
      error: 'Missing Authorization header. Expected: Bearer <API_KEY>',
    });
  }

  const providedKey = authHeader.slice(7); // Strip "Bearer "
  if (providedKey !== configuredKey) {
    return res.status(403).json({
      success: false,
      error: 'Invalid API key',
    });
  }

  next();
});

// ── Route Registration ────────────────────────────────────────────────────────
app.use('/health', require('./routes/health'));
app.use('/api/certificates', require('./routes/certificates'));

// ── 404 Handler ──────────────────────────────────────────────────────────────
app.use((_req, res) => {
  res.status(404).json({ success: false, error: 'Route not found' });
});

// ── Global Error Handler ─────────────────────────────────────────────────────
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  logger.error('Unhandled error', { error: err.message, stack: err.stack });
  const statusCode = err.status || err.statusCode || 500;
  res.status(statusCode).json({
    success: false,
    error: process.env.NODE_ENV === 'production'
      ? 'Internal server error'
      : err.message,
  });
});

module.exports = app;
