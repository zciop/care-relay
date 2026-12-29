// 돌봄 릴레이 (Care Relay) — peer-side receipt verifier (v3).
//
// The pharmacy and the clinic call verifyPeerReceipt() at their own door,
// BEFORE running any action. Order is fixed — the first failure is the answer:
//
//   no header           → 403 consent_receipt_required
//   malformed           → 401 invalid_consent_receipt
//   unknown issuer/key  → 401 invalid_consent_receipt
//   bad signature       → 401 invalid_consent_receipt
//   exp/aud/net/pur/req → 403 receipt_expired / receipt_audience_mismatch /
//                              receipt_purpose_mismatch / receipt_claim_mismatch
//   revoked session     → 403 receipt_revoked
//   replayed (once)     → 409 receipt_replayed
//   body key outside fld→ 403 receipt_field_violation
//
// Accepted receipts are remembered by jti so a single-use receipt can never
// be spent twice, and every decision lands in the peer's receipt log
// (GET /api/receipt-log).
import { sha256 } from '../shared/policy.mjs'
import { verifyWithJwk } from './receipt-keys.mjs'
import {
  RECEIPT_HEADER,
  RECEIPT_ERRORS,
  checkReceiptClaims,
  parseReceipt,
  receiptErrorStatus,
  receiptSigningInput,
} from '../shared/receipt.mjs'

function normalizeOriginLite(value) {
  try {
    return new URL(String(value)).origin
  } catch {
    return String(value || '')
  }
}

export function createReceiptLog() {
  return { entries: [], seenJti: new Set() }
}

function refuse(status, error, extra = {}) {
  return { ok: false, status, error, extra }
}

/**
 * @param {object} o
 * @param {import('node:http').IncomingMessage} o.req
 * @param {string} o.endpoint                       e.g. 'check-interactions'
 * @param {object} o.body                           parsed request body
 * @param {string} o.expectedOrigin                 this peer's own origin (aud)
 * @param {string} o.network                        e.g. 'care_pharmacy'
 * @param {string[]} o.allowedDataKeys              endpoint data keys (meds/newMed)
 * @param {{keyFor:Function,isAllowedIssuer:Function,verify:Function}} o.verifier
 * @param {() => Promise<Set<string>>|Set<string>} o.revocations   Set of revoked sid hashes
 * @param {{entries:Array,seenJti:Set<string>}} o.receiptLog
 * @param {() => Date} o.now
 * @param {string} [o.requestText]                  if set, must hash to claims.req (clinic question)
 */
export async function verifyPeerReceipt({
  req,
  endpoint,
  body,
  expectedOrigin,
  network,
  allowedDataKeys = [],
  verifier,
  revocations,
  receiptLog,
  now = () => new Date(),
  requestText = undefined,
}) {
  const raw = req.headers ? req.headers[RECEIPT_HEADER] || req.headers[RECEIPT_HEADER.toLowerCase()] : ''
  const log = (outcome, code, claims) => {
    receiptLog.entries.push({
      at: now().toISOString(),
      jti: claims?.jti || null,
      pur: claims?.pur || '',
      fld: Array.isArray(claims?.fld) ? [...claims.fld] : [],
      outcome,
      code: code || '',
      endpoint,
    })
    // keep the log bounded; seenJti stays intact for replay protection
    if (receiptLog.entries.length > 200) receiptLog.entries.splice(0, receiptLog.entries.length - 200)
  }

  if (!raw) {
    log('refused', RECEIPT_ERRORS.required)
    return refuse(403, RECEIPT_ERRORS.required)
  }
  const parsed = parseReceipt(String(raw))
  if (!parsed.ok) {
    log('refused', RECEIPT_ERRORS.invalid)
    return refuse(401, RECEIPT_ERRORS.invalid)
  }
  const { claims, sigBytes } = parsed

  if (!verifier || (claims.iss && verifier.isAllowedIssuer && !verifier.isAllowedIssuer(claims.iss))) {
    log('refused', RECEIPT_ERRORS.invalid, claims)
    return refuse(401, RECEIPT_ERRORS.invalid)
  }
  let key = null
  try {
    key = await verifier.keyFor(claims.iss, claims.v)
  } catch {
    key = null
  }
  if (!key || !key.jwk) {
    log('refused', RECEIPT_ERRORS.invalid, claims)
    return refuse(401, RECEIPT_ERRORS.invalid)
  }
  let valid = false
  try {
    valid = Boolean(verifier.verify(receiptSigningInput(claims), sigBytes, key.jwk))
  } catch {
    valid = false
  }
  if (!valid) {
    log('refused', RECEIPT_ERRORS.invalid, claims)
    return refuse(401, RECEIPT_ERRORS.invalid)
  }

  const chk = checkReceiptClaims(
    claims,
    {
      aud: expectedOrigin,
      net: network,
      ...(requestText !== undefined ? { req: sha256(String(requestText).trim()) } : {}),
      nowMs: now().getTime(),
    },
    now().getTime(),
  )
  if (!chk.ok) {
    log('refused', chk.error, claims)
    return refuse(chk.status || receiptErrorStatus(chk.error), chk.error)
  }

  // Session receipts stay valid until exp unless the person said "don't send to this site".
  if (claims.sc === 'session') {
    let revoked = null
    try {
      revoked = await revocations()
    } catch {
      revoked = null
    }
    const has = revoked instanceof Set ? revoked.has(claims.sid) : Array.isArray(revoked) ? revoked.includes(claims.sid) : false
    if (has) {
      log('refused', RECEIPT_ERRORS.revoked, claims)
      return refuse(403, RECEIPT_ERRORS.revoked)
    }
  }

  // Single-use receipts: the jti is spent on first acceptance.
  if (claims.sc === 'once' && receiptLog.seenJti.has(claims.jti)) {
    log('refused', RECEIPT_ERRORS.replayed, claims)
    return refuse(409, RECEIPT_ERRORS.replayed)
  }

  // Data keys in the body must be inside the receipt's field list.
  const dataKeys = Object.keys(body || {}).filter((k) => allowedDataKeys.includes(k))
  const outside = dataKeys.filter((k) => !claims.fld.includes(k))
  if (outside.length) {
    log('refused', RECEIPT_ERRORS.field, claims)
    return refuse(403, RECEIPT_ERRORS.field, { outside, allowed: claims.fld })
  }

  if (claims.sc === 'once') receiptLog.seenJti.add(claims.jti)
  log('accepted', '', claims)
  return {
    ok: true,
    receipt: {
      verified: true,
      jti: claims.jti,
      fld: claims.fld,
      pur: claims.pur,
      sc: claims.sc,
      iss: claims.iss,
      ch: claims.ch,
      req: claims.req,
    },
  }
}

/**
 * Build the verifier object a peer uses.
 *   sameProcessKey  — when guardian runs in this process: { kid, jwk } (no fetch)
 *   allowedIssuers  — origin strings allowed to sign (default: [guardianOrigin])
 *   fetchImpl       — for separately deployed peers: GET <iss>/.well-known/consent-receipt-key.json
 * Fails closed (null key) when the issuer is not allowed or the key cannot be fetched.
 */
export function createReceiptVerifier({
  guardianOrigin,
  allowedIssuers = null,
  sameProcessKey = null,
  fetchImpl = (...a) => globalThis.fetch(...a),
  timeoutMs = 3500,
  cacheMs = 10 * 60 * 1000,
  now = () => Date.now(),
} = {}) {
  const norm = (v) => normalizeOriginLite(v)
  const allowed = new Set(
    (Array.isArray(allowedIssuers) && allowedIssuers.length ? allowedIssuers : [guardianOrigin]).map(norm).filter(Boolean),
  )
  const cache = new Map() // iss → { kid, jwk, fetchedAt }

  function isAllowedIssuer(iss) {
    return allowed.has(norm(iss))
  }

  async function fetchKeyDoc(iss) {
    const res = await fetchImpl(`${norm(iss)}/.well-known/consent-receipt-key.json`, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) throw new Error('key_doc_unavailable')
    const doc = await res.json()
    if (!doc || doc.v !== 1 || doc.alg !== 'EdDSA' || doc.crv !== 'Ed25519' || !doc.kid || !doc.publicKeyJwk) {
      throw new Error('key_doc_invalid')
    }
    return { kid: doc.kid, jwk: doc.publicKeyJwk, fetchedAt: now() }
  }

  async function keyFor(iss) {
    if (!isAllowedIssuer(iss)) return null
    const n = norm(iss)
    if (sameProcessKey && n === norm(guardianOrigin)) return sameProcessKey
    const cached = cache.get(n)
    if (cached && now() - cached.fetchedAt < cacheMs) return cached
    try {
      const doc = await fetchKeyDoc(n)
      cache.set(n, doc)
      return doc
    } catch {
      return null
    }
  }

  return {
    isAllowedIssuer,
    keyFor,
    verify(signingInput, sigBytes, jwk) {
      return verifyWithJwk(signingInput, sigBytes, jwk)
    },
    clearCache() {
      cache.clear()
    },
  }
}
