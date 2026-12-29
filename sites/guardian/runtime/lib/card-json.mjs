// 돌봄 릴레이 (Care Relay) — Consent Card minimal JSON (v3).
//
// The <care-consent-card> web component, the audit log and the signed consent
// receipt all describe the SAME object: the card. This module builds that
// object with every required field of the OAW consent card JSON (v0.1) and
// hashes it with `shared/integrity.mjs` (sorted-keys-json-v1 — key-sorted JSON,
// the same canonicalisation used for the integrity pins; not full RFC 8785).
//
//   cardHashOf(card) = 'sha256:' + hashJson(card minus { hash, audit_chain })
//
// The receipt's `ch` claim carries this hash, so the card the person saw and
// the receipt the peer verifies are provably the same object.
//
// Isomorphic ESM: zero Node built-ins.
import { hashJson } from './integrity.mjs'
import { sha256 } from './policy.mjs'

export const CARD_JSON_VERSION = '0.1'

export const CARD_REQUIRED_FIELDS = [
  'v',
  'id',
  'session',
  'created_at',
  'destination',
  'purpose',
  'request',
  'fields',
  'never_shared',
  'diff',
  'scope',
  'revoked',
  'hash',
  'audit_chain',
]

function clone(x) {
  return JSON.parse(JSON.stringify(x))
}

function hostOf(origin) {
  try {
    return new URL(origin).host
  } catch {
    return String(origin || '')
  }
}

/** Hash of the card minus the fields that are filled after hashing. */
export async function cardHashOf(card) {
  const copy = clone(card || {})
  delete copy.hash
  delete copy.audit_chain
  return 'sha256:' + (await hashJson(copy))
}

/**
 * Build the minimal Consent Card JSON.
 * Accepts either { fields: ['meds'] , reads: [{key,label}] } or pre-built field objects.
 */
export async function buildConsentCardJson({
  id,
  session,
  createdAt,
  origin,
  host,
  network,
  purpose = '',
  requestText = '',
  fields = [],
  reads = null,
  neverShared = [],
  diff = null,
  scopeKind = 'allow-once',
  purposeBound = true,
  ttl = 1800,
  lastRule = null,
  delegation = null,
  grant = null,
  denial = null,
  revoked = false,
} = {}) {
  const labelByKey = new Map()
  for (const r of reads || []) if (r && r.key) labelByKey.set(r.key, r.label || r.key)
  const fieldObjs = (Array.isArray(fields) ? fields : []).map((f) =>
    f && typeof f === 'object' ? { key: String(f.key), label: String(f.label ?? f.key) } : { key: String(f), label: String(labelByKey.get(String(f)) || f) },
  )
  const neverSharedList = [...new Set((neverShared || []).map(String))]
  const diffObj = diff || (() => {
    const known = fieldObjs.filter((f) => f.alreadyShared).length
    return { new: Math.max(0, fieldObjs.length - known), already_shared: known, never_shared: neverSharedList.length }
  })()
  const normalizedDiff = {
    new: Number(diffObj.new ?? 0),
    already_shared: Number(diffObj.already_shared ?? diffObj.alreadyShared ?? 0),
    never_shared: Number(diffObj.never_shared ?? diffObj.neverShared ?? neverSharedList.length),
  }
  const card = {
    v: CARD_JSON_VERSION,
    id: String(id || ''),
    session: String(session || ''),
    created_at: String(createdAt || new Date().toISOString()),
    destination: {
      origin: String(origin || ''),
      host: String(host || hostOf(origin)),
      network: String(network || ''),
    },
    purpose: String(purpose || ''),
    request: { text: String(requestText || ''), sha256: sha256(String(requestText || '')) },
    fields: fieldObjs,
    never_shared: neverSharedList,
    diff: normalizedDiff,
    scope: { kind: scopeKind, purpose_bound: Boolean(purposeBound), ttl: Number(ttl) },
    last_rule: lastRule || null,
    delegation: delegation || null,
    grant: grant || null,
    denial: denial || null,
    revoked: Boolean(revoked),
    integrity: { algorithm: 'sha256', verified: true },
    hash: '',
    audit_chain: null,
  }
  card.hash = await cardHashOf(card)
  return card
}

/** Structural validation of a card JSON object (14 required fields + formats). */
export function validateCardJson(card) {
  const errors = []
  if (!card || typeof card !== 'object' || Array.isArray(card)) return { ok: false, errors: ['not_object'] }
  for (const key of CARD_REQUIRED_FIELDS) {
    if (!(key in card)) errors.push(`missing:${key}`)
  }
  if (card.v !== CARD_JSON_VERSION) errors.push('invalid_version')
  if (typeof card.id !== 'string' || !card.id) errors.push('invalid_id')
  if (typeof card.hash !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(card.hash)) errors.push('invalid_hash')
  if (!card.request || typeof card.request !== 'object') errors.push('invalid_request')
  else if (typeof card.request.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(card.request.sha256)) errors.push('invalid_request_sha256')
  if (!card.destination || typeof card.destination !== 'object' || !card.destination.origin || !card.destination.host) errors.push('invalid_destination')
  if (!Array.isArray(card.fields) || card.fields.some((f) => !f || typeof f.key !== 'string')) errors.push('invalid_fields')
  if (!Array.isArray(card.never_shared)) errors.push('invalid_never_shared')
  if (!card.diff || typeof card.diff !== 'object') errors.push('invalid_diff')
  if (!card.scope || typeof card.scope !== 'object' || typeof card.scope.kind !== 'string') errors.push('invalid_scope')
  if (typeof card.revoked !== 'boolean') errors.push('invalid_revoked')
  return { ok: errors.length === 0, errors }
}
