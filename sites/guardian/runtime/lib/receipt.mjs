// 돌봄 릴레이 (Care Relay) — consent receipt (v3).
//
// A receipt is what the guardian's consent registry mints when a hop is
// authorized. It is signed by the guardian (Ed25519, server/receipt-keys.mjs)
// and verified by the PEER (server/receipt-verify.mjs) before the peer answers:
//
//   x-care-consent: ccr1.<base64url(claims)>.<base64url(signature)>
//
// The claims bind one hop to what the person actually saw on the card:
//   aud  destination origin          pur  purpose
//   req  sha256 of the request text  fld  the approved fields (sorted)
//   net  peer network name           sc   'once' | 'session'
//   ch   sha256 of the consent card JSON (shared/card-json.mjs)
//   sid  sha256('care-relay-session:' + sessionId)  — the raw session never leaves
//
// Isomorphic ESM: zero Node built-ins (browser runtime + server + tests).
import { canonicalJson } from './integrity.mjs'

export const RECEIPT_VERSION = 1
export const RECEIPT_PREFIX = 'ccr1'
export const RECEIPT_HEADER = 'x-care-consent'
export const RECEIPT_SIGNING_CONTEXT = 'care-relay-consent-receipt-v1\n'
export const RECEIPT_MAX_BYTES = 2048

export const RECEIPT_ERRORS = {
  required: 'consent_receipt_required', // 403
  invalid: 'invalid_consent_receipt', // 401
  audience: 'receipt_audience_mismatch', // 403
  purpose: 'receipt_purpose_mismatch', // 403
  expired: 'receipt_expired', // 403
  replayed: 'receipt_replayed', // 409
  revoked: 'receipt_revoked', // 403
  field: 'receipt_field_violation', // 403
  claim: 'receipt_claim_mismatch', // 403
}

const ERROR_STATUS = {
  [RECEIPT_ERRORS.required]: 403,
  [RECEIPT_ERRORS.invalid]: 401,
  [RECEIPT_ERRORS.audience]: 403,
  [RECEIPT_ERRORS.purpose]: 403,
  [RECEIPT_ERRORS.expired]: 403,
  [RECEIPT_ERRORS.replayed]: 409,
  [RECEIPT_ERRORS.revoked]: 403,
  [RECEIPT_ERRORS.field]: 403,
  [RECEIPT_ERRORS.claim]: 403,
}

export function receiptErrorStatus(code) {
  return ERROR_STATUS[code] || 403
}

// --------------------------------------------------------------------------
// base64url over UTF-8 bytes (Buffer when present, btoa/atob otherwise)
// --------------------------------------------------------------------------
function bytesToB64url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  if (typeof globalThis.Buffer === 'function') {
    return globalThis.Buffer.from(u8).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }
  let binary = ''
  for (let i = 0; i < u8.length; i++) binary += String.fromCharCode(u8[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function b64urlToBytes(text) {
  const clean = String(text || '').replace(/-/g, '+').replace(/_/g, '/')
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null
  const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4)
  if (typeof globalThis.Buffer === 'function') return new Uint8Array(globalThis.Buffer.from(padded, 'base64'))
  const binary = atob(padded)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

function stringToB64url(text) {
  return bytesToB64url(new TextEncoder().encode(String(text)))
}

function b64urlToString(text) {
  const bytes = b64urlToBytes(text)
  if (!bytes) return null
  try {
    return new TextDecoder().decode(bytes)
  } catch {
    return null
  }
}

export { bytesToB64url, b64urlToBytes }

// --------------------------------------------------------------------------
// claims
// --------------------------------------------------------------------------
/**
 * Build receipt claims. fld is de-duplicated + sorted; iat/exp are seconds.
 * `sha256Hex` is the synchronous SHA-256 hex function from shared/policy.mjs.
 */
export function buildReceiptClaims({
  jti,
  sessionHash: sidHash,
  iss,
  aud,
  network,
  purpose,
  requestText,
  fields,
  scope,
  cardHash = '',
  iat,
  exp,
  sha256Hex,
}) {
  if (typeof sha256Hex !== 'function') throw new Error('sha256Hex is required')
  const fld = [...new Set((fields || []).map(String))].sort()
  return {
    v: RECEIPT_VERSION,
    jti: String(jti || ''),
    sid: String(sidHash || ''),
    iss: String(iss || ''),
    aud: String(aud || ''),
    net: String(network || ''),
    pur: String(purpose || ''),
    req: sha256Hex(String(requestText || '')),
    fld,
    sc: scope === 'session' ? 'session' : 'once',
    ch: String(cardHash || ''),
    iat: Math.floor(iat / 1000),
    exp: Math.floor(exp / 1000),
  }
}

/** Domain-separated canonical JSON that gets signed. */
export function receiptSigningInput(claims) {
  return RECEIPT_SIGNING_CONTEXT + canonicalJson(claims)
}

/** ccr1.<b64url(claims)>.<b64url(sigBytes)> */
export function encodeReceipt(claims, sigBytes) {
  const u8 = sigBytes instanceof Uint8Array ? sigBytes : new Uint8Array(sigBytes)
  return `${RECEIPT_PREFIX}.${stringToB64url(JSON.stringify(claims))}.${bytesToB64url(u8)}`
}

/** Parse and structurally validate a header value. Never throws. */
export function parseReceipt(header) {
  if (typeof header !== 'string') return { ok: false, error: 'malformed' }
  const raw = header.trim()
  if (!raw || raw.length > RECEIPT_MAX_BYTES) return { ok: false, error: 'malformed' }
  const parts = raw.split('.')
  if (parts.length !== 3 || parts[0] !== RECEIPT_PREFIX) return { ok: false, error: 'malformed' }
  const json = b64urlToString(parts[1])
  if (!json) return { ok: false, error: 'malformed' }
  let claims
  try {
    claims = JSON.parse(json)
  } catch {
    return { ok: false, error: 'malformed' }
  }
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) return { ok: false, error: 'malformed' }
  if (claims.v !== RECEIPT_VERSION) return { ok: false, error: 'malformed' }
  if (typeof claims.jti !== 'string' || !claims.jti) return { ok: false, error: 'malformed' }
  if (typeof claims.aud !== 'string' || !claims.aud) return { ok: false, error: 'malformed' }
  if (typeof claims.iss !== 'string' || !claims.iss) return { ok: false, error: 'malformed' }
  if (typeof claims.req !== 'string' || !/^[0-9a-f]{64}$/.test(claims.req)) return { ok: false, error: 'malformed' }
  if (!Array.isArray(claims.fld) || claims.fld.some((f) => typeof f !== 'string')) return { ok: false, error: 'malformed' }
  if (claims.sc !== 'once' && claims.sc !== 'session') return { ok: false, error: 'malformed' }
  if (!Number.isFinite(claims.iat) || !Number.isFinite(claims.exp)) return { ok: false, error: 'malformed' }
  const sigBytes = b64urlToBytes(parts[2])
  if (!sigBytes || sigBytes.length !== 64) return { ok: false, error: 'malformed' }
  return { ok: true, claims, sigBytes }
}

/** Claims only (used by the browser runtime for its local claim check). */
export function decodeReceiptClaims(header) {
  const p = parseReceipt(header)
  return p.ok ? p.claims : null
}

function sameOrigin(a, b) {
  const norm = (v) => {
    try {
      return new URL(String(v)).origin
    } catch {
      return String(v || '')
    }
  }
  return norm(a) === norm(b)
}

function sameSet(a, b) {
  const A = [...new Set((a || []).map(String))].sort()
  const B = [...new Set((b || []).map(String))].sort()
  return A.length === B.length && A.every((v, i) => v === B[i])
}

/**
 * Local claim check. Order is fixed: exp → aud → net → pur → req → fld.
 * expect = { aud, net?, pur?, req?, fld?, nowMs? }
 * @returns {{ok:true}} or {{ok:false, error:string, status:number}}
 */
export function checkReceiptClaims(claims, expect = {}, nowMs) {
  const now = nowMs ?? expect.nowMs ?? Date.now()
  const fail = (error) => ({ ok: false, error, status: receiptErrorStatus(error) })
  if (!claims || typeof claims !== 'object') return fail(RECEIPT_ERRORS.invalid)
  if (!Number.isFinite(claims.exp) || claims.exp * 1000 <= now) return fail(RECEIPT_ERRORS.expired)
  if (expect.aud && !sameOrigin(claims.aud, expect.aud)) return fail(RECEIPT_ERRORS.audience)
  if (expect.net && claims.net !== expect.net) return fail(RECEIPT_ERRORS.purpose)
  if (expect.pur !== undefined && expect.pur !== null && claims.pur !== String(expect.pur)) return fail(RECEIPT_ERRORS.purpose)
  if (expect.req && claims.req !== String(expect.req)) return fail(RECEIPT_ERRORS.claim)
  if (expect.fld !== undefined && expect.fld !== null && !sameSet(claims.fld, expect.fld)) return fail(RECEIPT_ERRORS.field)
  return { ok: true }
}

/** sid claim: hash of the session id with a fixed domain prefix. */
export function sessionHash(sha256Hex, sessionId) {
  return sha256Hex('care-relay-session:' + String(sessionId || ''))
}
