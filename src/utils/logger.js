'use strict';

const winston = require('winston');
const path = require('path');
const fs = require('fs');

// ── Ensure log directory exists ──────────────────────────────────────────────
const logDir = process.env.LOG_DIR || './logs';
if (!fs.existsSync(logDir)) {
  fs.mkdirSync(logDir, { recursive: true });
}

// ── Custom log format ────────────────────────────────────────────────────────
const logFormat = winston.format.combine(
  winston.format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss' }),
  winston.format.errors({ stack: true }),
  winston.format.splat(),
  winston.format.printf(({ timestamp, level, message, stack, ...meta }) => {
    const metaStr = Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : '';
    const base = `[${timestamp}] ${level.toUpperCase().padEnd(7)} ${message}${metaStr}`;
    return stack ? `${base}\n${stack}` : base;
  })
);

// ── Console format (colorized for readability) ───────────────────────────────
const consoleFormat = winston.format.combine(
  winston.format.colorize(),
  winston.format.timestamp({ format: 'HH:mm:ss' }),
  winston.format.printf(({ timestamp, level, message, stack, ...meta }) => {
    const metaStr = Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : '';
    const base = `[${timestamp}] ${level} ${message}${metaStr}`;
    return stack ? `${base}\n${stack}` : base;
  })
);

// ── Logger singleton ─────────────────────────────────────────────────────────
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: logFormat,
  transports: [
    // Structured JSON to files
    new winston.transports.File({
      filename: path.join(logDir, 'error.log'),
      level: 'error',
      maxsize: 10 * 1024 * 1024, // 10 MB
      maxFiles: 5,
      tailable: true,
    }),
    new winston.transports.File({
      filename: path.join(logDir, 'combined.log'),
      maxsize: 20 * 1024 * 1024, // 20 MB
      maxFiles: 10,
      tailable: true,
    }),
  ],
});

// Add console transport outside of production
if (process.env.NODE_ENV !== 'production') {
  logger.add(
    new winston.transports.Console({ format: consoleFormat })
  );
} else {
  // In production, also log to console but without color (for systemd/Docker)
  logger.add(
    new winston.transports.Console({ format: logFormat })
  );
}

module.exports = logger;
