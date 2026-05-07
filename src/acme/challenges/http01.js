'use strict';

/**
 * HTTP-01 Challenge Handler
 *
 * How HTTP-01 works:
 *   1. ACME server issues a token + keyAuthorization string
 *   2. We must serve keyAuthorization at:
 *      http://<domain>/.well-known/acme-challenge/<token>
 *   3. ACME server fetches that URL to verify domain control
 *   4. After verification, we clean up the token
 *
 * This handler maintains an in-memory map of token→keyAuthorization pairs.
 * The Express server is pre-configured to serve this map at the challenge path.
 */

// In-memory token store: { [token]: keyAuthorization }
const challengeTokens = new Map();

/**
 * Called by acme-client when it needs us to serve the challenge.
 *
 * @param {object} _authz   - Authorization object (unused here)
 * @param {object} challenge - Challenge object with type, token, etc.
 * @param {string} keyAuthorization - The value to serve at the challenge URL
 */
async function setChallengeToken(_authz, challenge, keyAuthorization) {
  if (challenge.type !== 'http-01') {
    throw new Error(`http01 handler received wrong challenge type: ${challenge.type}`);
  }

  challengeTokens.set(challenge.token, keyAuthorization);
}

/**
 * Called by acme-client after the challenge has been verified (or failed).
 * Removes the token from the in-memory store.
 *
 * @param {object} _authz
 * @param {object} challenge
 */
async function removeChallengeToken(_authz, challenge) {
  challengeTokens.delete(challenge.token);
}

/**
 * Looks up a token in the challenge store.
 * Used by the Express route handler: GET /.well-known/acme-challenge/:token
 *
 * @param {string} token
 * @returns {string|undefined} The keyAuthorization string, or undefined if not found
 */
function getTokenResponse(token) {
  return challengeTokens.get(token);
}

/**
 * Returns the acme-client compatible challenge function pair.
 * Pass this to acme.auto() or acme.getCertificate() challengeCreateFn/RemoveFn.
 */
function getChallengeHandlers() {
  return {
    challengeCreateFn: setChallengeToken,
    challengeRemoveFn: removeChallengeToken,
  };
}

module.exports = { getTokenResponse, getChallengeHandlers };
