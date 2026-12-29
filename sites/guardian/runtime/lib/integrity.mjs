// 돌봄 릴레이 (Care Relay) — SHA-256 integrity verification for published files.
//
// Every published `agent-manifest.json` and `*.network.json` is pinned in
// `sites/guardian/integrity.json` by `npm run build:networks`. The relay
// verifies each peer file against its pin BEFORE trusting or validating it and
// fails closed on mismatch (`integrity_mismatch` / `integrity_not_pinned`).
//
// Hash backend: WebCrypto (`globalThis.crypto.subtle`, available in browsers and
// Node 22+) with a `node:crypto` fallback. JSON is canonicalised (recursively
// sorted object keys, no whitespace) so formatting never matters, but any value
// or key change does.
//
// Zero dependencies.

export const INTEGRITY_ALGORITHM = 'sha256'
export const INTEGRITY_CANONICALIZATION = 'sorted-keys-json-v1'

// The six pinned artifacts: the caller site's own templates plus both peers.
export const INTEGRITY_ARTIFACTS = [
  { key: 'guardian/agent-manifest.json', site: 'guardian', file: 'agent-manifest.json' },
  { key: 'guardian/care_relay.network.json', site: 'guardian', file: 'care_relay.network.json' },
  { key: 'pharmacy/agent-manifest.json', site: 'pharmacy', file: 'agent-manifest.json' },
  { key: 'pharmacy/care_pharmacy.network.json', site: 'pharmacy', file: 'care_pharmacy.network.json' },
  { key: 'clinic/agent-manifest.json', site: 'clinic', file: 'agent-manifest.json' },
  { key: 'clinic/care_clinic.network.json', site: 'clinic', file: 'care_clinic.network.json' },
]

/** Deterministic JSON: object keys sorted recursively, no whitespace. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value ?? null)
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v)).join(',') + ']'
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort()
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}'
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input
  if (input instanceof ArrayBuffer) return new Uint8Array(input)
  return new TextEncoder().encode(String(input))
}

/** SHA-256 (lower-case hex) via WebCrypto, falling back to node:crypto. */
export async function sha256Hex(input) {
  const bytes = toBytes(input)
  const subtle = globalThis.crypto && globalThis.crypto.subtle
  if (subtle && typeof subtle.digest === 'function') {
    const digest = await subtle.digest('SHA-256', bytes)
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
  }
  const { createHash } = await import('node:crypto')
  return createHash('sha256').update(bytes).digest('hex')
}

/** SHA-256 of a JSON value after canonicalisation. */
export async function hashJson(value) {
  return sha256Hex(canonicalJson(value))
}

/** Compare a document's canonical hash with a pinned lower-case hex digest. */
export async function verifyHash(expectedSha256, value) {
  const expected = String(expectedSha256 || '').trim().toLowerCase()
  const actualSha256 = await hashJson(value)
  const ok = /^[0-9a-f]{64}$/.test(expected) && actualSha256 === expected
  return { ok, expectedSha256: expected, actualSha256 }
}

/**
 * Build an integrity record from `{ key: jsonObject }`.
 * @returns {{version:number, algorithm:string, canonicalization:string, generatedBy:string, artifacts:Record<string,string>}}
 */
export async function createIntegrityRecord(providedByKey) {
  const artifacts = {}
  for (const key of Object.keys(providedByKey).sort()) {
    artifacts[key] = await hashJson(providedByKey[key])
  }
  return {
    version: 1,
    algorithm: INTEGRITY_ALGORITHM,
    canonicalization: INTEGRITY_CANONICALIZATION,
    generatedBy: 'scripts/build-networks.mjs',
    artifacts,
  }
}

/**
 * Verify supplied documents against a pinned record.
 * @returns {{verified:boolean, results:Array<{key:string, expectedSha256:string, actualSha256:string, ok:boolean}>}}
 */
export async function verifyIntegrityRecord(record, providedByKey) {
  const pins = record && typeof record.artifacts === 'object' ? record.artifacts : {}
  const results = []
  for (const key of Object.keys(providedByKey).sort()) {
    const expectedSha256 = String(pins[key] || '').toLowerCase()
    const actualSha256 = await hashJson(providedByKey[key])
    const ok = /^[0-9a-f]{64}$/.test(expectedSha256) && actualSha256 === expectedSha256
    results.push({ key, expectedSha256, actualSha256, ok })
  }
  return { verified: results.length > 0 && results.every((r) => r.ok), results }
}
