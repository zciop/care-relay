// Care Relay v3 — consent receipt, card JSON, real drift + re-consent (T1–T19).
import test from 'node:test'
import assert from 'node:assert/strict'
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { startRelayServers } from '../server/index.mjs'
import { loadOrCreateReceiptKeys } from '../server/receipt-keys.mjs'
import { diffPublished, applyDrift, approveDrift, restoreDrift } from '../server/drift.mjs'
import { sha256 } from '../shared/policy.mjs'
import { hashJson } from '../shared/integrity.mjs'
import {
  RECEIPT_ERRORS,
  buildReceiptClaims,
  checkReceiptClaims,
  encodeReceipt,
  parseReceipt,
  receiptSigningInput,
  sessionHash,
} from '../shared/receipt.mjs'
import { CARD_REQUIRED_FIELDS, buildConsentCardJson, cardHashOf, validateCardJson } from '../shared/card-json.mjs'
import { createCareRuntime } from '../sites/guardian/runtime/care-runtime.js'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

const REQ = '어머니가 새로 처방받은 이부프로펜 200mg과 현재 복용약(암로디핀 5mg, 메트포르민 500mg)의 상호작용 확인을 부탁드려요.'
const PURPOSE = '복약 상호작용 확인'
const MEDS = [
  { name: '암로디핀', dose: '5mg' },
  { name: '이부프로펜', dose: '200mg', newlyPrescribed: true },
]

async function withRelay(fn, opts = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-receipt-'))
  const relay = await startRelayServers({ ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir, ...opts })
  try {
    await fn(relay, dataDir)
  } finally {
    await relay.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

async function getJson(url, headers = {}) {
  const res = await fetch(url, { headers })
  return { status: res.status, headers: res.headers, json: await res.json().catch(() => null) }
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  })
  return { status: res.status, headers: res.headers, json: await res.json().catch(() => null) }
}

/** decide (allow-once) + authorize → receipt */
async function mintOnce(relay, { sessionId, origin, request = REQ, purpose = PURPOSE, fields = ['meds'] }) {
  const decide = await postJson(`${relay.origins.guardian}/api/consent/decide`, {
    sessionId,
    origin,
    decision: 'allow-once',
    purpose,
    request,
    fields,
  })
  assert.equal(decide.status, 200, JSON.stringify(decide.json))
  const auth = await postJson(`${relay.origins.guardian}/api/consent/authorize`, {
    sessionId,
    origin,
    grantId: decide.json.grantId,
    purpose,
    fields,
    request,
  })
  assert.equal(auth.status, 200, JSON.stringify(auth.json))
  return { decide, auth, receipt: auth.json.receipt, claims: parseReceipt(auth.json.receipt).claims }
}

// ---------------------------------------------------------------------------
// T1–T5: receipt module + keys (unit)
// ---------------------------------------------------------------------------
test('T1 buildReceiptClaims is deterministic: fld sorted + deduped, req = sha256(text), iat/exp in seconds', () => {
  const iat = 1767000000123
  const exp = 1767001800999
  const a = buildReceiptClaims({
    jti: 'cr_1', sessionHash: 'sid', iss: 'https://g.example', aud: 'https://p.example', network: 'care_pharmacy',
    purpose: PURPOSE, requestText: REQ, fields: ['newMed', 'meds', 'meds'], scope: 'once', cardHash: '', iat, exp, sha256Hex: sha256,
  })
  assert.deepEqual(a.fld, ['meds', 'newMed'])
  assert.equal(a.req, sha256(REQ))
  assert.equal(a.iat, Math.floor(iat / 1000))
  assert.equal(a.exp, Math.floor(exp / 1000))
  assert.equal(a.v, 1)
  assert.equal(a.sc, 'once')
  assert.equal(a.ch, '')
  const b = buildReceiptClaims({
    jti: 'cr_1', sessionHash: 'sid', iss: 'https://g.example', aud: 'https://p.example', network: 'care_pharmacy',
    purpose: PURPOSE, requestText: REQ, fields: ['meds', 'newMed'], scope: 'session', iat, exp, sha256Hex: sha256,
  })
  assert.equal(b.sc, 'session')
  assert.equal(b.fld.join(','), a.fld.join(','))
  assert.equal(receiptSigningInput(a), receiptSigningInput({ ...a }))
  assert.equal(sessionHash(sha256, 's1'), sha256('care-relay-session:s1'))
})

test('T2 encodeReceipt / parseReceipt round-trip with a Korean purpose; tamper → malformed; >2KB → malformed', () => {
  const claims = buildReceiptClaims({
    jti: 'cr_2', sessionHash: 'sid', iss: 'https://g.example', aud: 'https://p.example', network: 'care_pharmacy',
    purpose: '복약 상호작용 확인 — 한국어 목적', requestText: REQ, fields: ['meds'], scope: 'once', cardHash: '', iat: Date.now(), exp: Date.now() + 60000, sha256Hex: sha256,
  })
  const sig = new Uint8Array(64).fill(7)
  const header = encodeReceipt(claims, sig)
  assert.match(header, /^ccr1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)
  const parsed = parseReceipt(header)
  assert.equal(parsed.ok, true)
  assert.deepEqual(parsed.claims, claims)
  assert.equal(parsed.sigBytes.length, 64)
  // 1-char change in the payload → invalid JSON or different claims, never silently accepted
  const parts = header.split('.')
  const broken = `${parts[0]}.${parts[1].slice(0, -2)}.${parts[2]}`
  const parsedBroken = parseReceipt(broken)
  assert.equal(parsedBroken.ok, false)
  assert.equal(parsedBroken.error, 'malformed')
  assert.equal(parseReceipt('nope.abc.def').ok, false)
  assert.equal(parseReceipt(header + 'x'.repeat(2000)).ok, false)
  assert.equal(parseReceipt(null).ok, false)
  // UTF-8 purpose survives
  assert.equal(parsed.claims.pur, '복약 상호작용 확인 — 한국어 목적')
})

test('T3 checkReceiptClaims: expired, aud, net, pur, req, fld mismatches each fail with their own code (fixed order)', () => {
  const now = Date.now()
  const claims = buildReceiptClaims({
    jti: 'cr_3', sessionHash: 'sid', iss: 'https://g.example', aud: 'https://pharmacy.example', network: 'care_pharmacy',
    purpose: PURPOSE, requestText: REQ, fields: ['meds'], scope: 'once', cardHash: '', iat: now, exp: now + 60000, sha256Hex: sha256,
  })
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example', net: 'care_pharmacy', pur: PURPOSE, req: sha256(REQ), fld: ['meds'] }, now).ok, true)
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example' }, now + 120000).error, 'receipt_expired')
  assert.equal(checkReceiptClaims(claims, { aud: 'https://clinic.example' }, now).error, 'receipt_audience_mismatch')
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example', net: 'care_clinic' }, now).error, 'receipt_purpose_mismatch')
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example', pur: '다른 목적' }, now).error, 'receipt_purpose_mismatch')
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example', req: sha256('other') }, now).error, 'receipt_claim_mismatch')
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example', fld: ['meds', 'newMed'] }, now).error, 'receipt_field_violation')
  assert.equal(checkReceiptClaims(claims, { aud: 'https://pharmacy.example', fld: ['meds'] }, now).ok, true)
})

test('T4 Ed25519 sign/verify: another key fails, a 1-byte payload change fails', async () => {
  const dirA = mkdtempSync(join(tmpdir(), 'care-key-a-'))
  const dirB = mkdtempSync(join(tmpdir(), 'care-key-b-'))
  try {
    const a = loadOrCreateReceiptKeys({ dataDir: dirA, env: {} })
    const b = loadOrCreateReceiptKeys({ dataDir: dirB, env: {} })
    const input = 'care-relay-consent-receipt-v1\n{"a":1}'
    const sig = a.sign(input)
    assert.equal(a.verify(input, sig), true)
    assert.equal(b.verify(input, sig), false)
    assert.equal(a.verify(input + ' ', sig), false)
    assert.equal(a.sign(input + ' ').equals(sig), false)
    assert.notEqual(a.kid, b.kid)
  } finally {
    rmSync(dirA, { recursive: true, force: true })
    rmSync(dirB, { recursive: true, force: true })
  }
})

test('T5 key persistence: same dataDir after restart → same kid; public document carries no private material', () => {
  const dir = mkdtempSync(join(tmpdir(), 'care-key-p-'))
  try {
    const k1 = loadOrCreateReceiptKeys({ dataDir: dir, env: {} })
    const k2 = loadOrCreateReceiptKeys({ dataDir: dir, env: {} })
    assert.equal(k1.kid, k2.kid)
    assert.deepEqual(k1.publicJwk, k2.publicJwk)
    const doc = k1.publicDocument('https://guardian.example')
    assert.equal(doc.v, 1)
    assert.equal(doc.alg, 'EdDSA')
    assert.equal(doc.crv, 'Ed25519')
    assert.equal(doc.kid, k1.kid)
    assert.equal(doc.issuer, 'https://guardian.example')
    assert.equal(doc.publicKeyJwk.kty, 'OKP')
    const json = JSON.stringify(doc)
    assert.ok(!json.includes('"d"'))
    assert.ok(!json.includes('PRIVATE KEY'))
    assert.ok(!json.includes('privateKey'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

// ---------------------------------------------------------------------------
// T6–T11: peer verification over HTTP
// ---------------------------------------------------------------------------
test('T6 peer /api/check-interactions without a receipt → 403 consent_receipt_required + receipt-log refused entry', async () => {
  await withRelay(async (relay) => {
    const { pharmacy } = relay.origins
    const res = await postJson(`${pharmacy}/api/check-interactions`, { meds: [] })
    assert.equal(res.status, 403)
    assert.equal(res.json.error, 'consent_receipt_required')
    const log = await getJson(`${pharmacy}/api/receipt-log`)
    assert.equal(log.status, 200)
    const last = log.json.entries.at(-1)
    assert.equal(last.outcome, 'refused')
    assert.equal(last.code, 'consent_receipt_required')
    assert.equal(last.endpoint, 'check-interactions')
    // The other two peer endpoints refuse the same way.
    const slots = await postJson(`${pharmacy}/api/list-pickup-slots`, {})
    assert.equal(slots.status, 403)
    assert.equal(slots.json.error, 'consent_receipt_required')
    const clinic = await postJson(`${relay.origins.clinic}/api/request-prescriber-check`, { meds: [], question: REQ })
    assert.equal(clinic.status, 403)
    assert.equal(clinic.json.error, 'consent_receipt_required')
  })
})

test('T7 valid once receipt (fld ["meds"]) → 200 + receipt.verified + accepted receipt-log + card hash bound in ch', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const sessionId = 's-t7'
    const card = await buildConsentCardJson({
      id: 'cc_t7', session: sessionId, createdAt: new Date().toISOString(), origin: pharmacy, network: 'care_pharmacy',
      purpose: PURPOSE, requestText: REQ, fields: ['meds'], neverShared: ['guardian_contact'],
    })
    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId, origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds'], card,
    })
    assert.equal(decide.status, 200)
    assert.equal(decide.json.cardHash, card.hash)
    const auth = await postJson(`${guardian}/api/consent/authorize`, {
      sessionId, origin: pharmacy, grantId: decide.json.grantId, purpose: PURPOSE, fields: ['meds'], request: REQ,
    })
    assert.equal(auth.status, 200)
    assert.ok(auth.json.receipt)
    const claims = parseReceipt(auth.json.receipt).claims
    assert.equal(claims.ch, card.hash)
    assert.equal(claims.aud, pharmacy)
    assert.equal(claims.net, 'care_pharmacy')
    assert.equal(claims.pur, PURPOSE)
    assert.equal(claims.req, sha256(REQ))
    assert.deepEqual(claims.fld, ['meds'])
    assert.equal(claims.sc, 'once')
    assert.equal(claims.iss, guardian)

    const res = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS, lang: 'ko' }, { 'x-care-consent': auth.json.receipt })
    assert.equal(res.status, 200, JSON.stringify(res.json))
    assert.equal(res.json.ok, true)
    assert.equal(res.json.findings.length, 1)
    assert.equal(res.json.receipt.verified, true)
    assert.equal(res.json.receipt.jti, claims.jti)
    assert.deepEqual(res.json.receipt.fld, ['meds'])
    assert.equal(res.json.receipt.pur, PURPOSE)
    assert.equal(res.json.receipt.sc, 'once')

    const log = await getJson(`${pharmacy}/api/receipt-log`)
    const last = log.json.entries.at(-1)
    assert.equal(last.outcome, 'accepted')
    assert.equal(last.jti, claims.jti)
    assert.deepEqual(last.fld, ['meds'])
  })
})

test('T8 replaying the same once receipt → 409 receipt_replayed', async () => {
  await withRelay(async (relay) => {
    const { pharmacy } = relay.origins
    const { receipt } = await mintOnce(relay, { sessionId: 's-t8', origin: pharmacy, fields: ['meds'] })
    const first = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': receipt })
    assert.equal(first.status, 200)
    const second = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': receipt })
    assert.equal(second.status, 409)
    assert.equal(second.json.error, 'receipt_replayed')
    const log = await getJson(`${pharmacy}/api/receipt-log`)
    assert.equal(log.json.entries.at(-1).code, 'receipt_replayed')
    assert.equal(log.json.entries.at(-1).outcome, 'refused')
  })
})

test('T9 fld ["meds"] receipt + body with newMed → 403 receipt_field_violation; only meds → 200', async () => {
  await withRelay(async (relay) => {
    const { pharmacy } = relay.origins
    const a = await mintOnce(relay, { sessionId: 's-t9a', origin: pharmacy, fields: ['meds'] })
    const violation = await postJson(
      `${pharmacy}/api/check-interactions`,
      { meds: MEDS, newMed: { name: '이부프로펜', dose: '200mg' } },
      { 'x-care-consent': a.receipt },
    )
    assert.equal(violation.status, 403)
    assert.equal(violation.json.error, 'receipt_field_violation')
    assert.deepEqual(violation.json.outside, ['newMed'])
    assert.deepEqual(violation.json.allowed, ['meds'])
    // The refused receipt (once) was not spent by a field violation → only meds now succeeds.
    const ok = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': a.receipt })
    assert.equal(ok.status, 200, JSON.stringify(ok.json))
    assert.equal(ok.json.receipt.verified, true)
    // list-pickup-slots has no data keys: a meds receipt still opens it (fresh receipt).
    const b = await mintOnce(relay, { sessionId: 's-t9b', origin: pharmacy, fields: ['meds'] })
    const slots = await postJson(`${pharmacy}/api/list-pickup-slots`, { lang: 'ko' }, { 'x-care-consent': b.receipt })
    assert.equal(slots.status, 200)
    assert.equal(slots.json.nextRefillDate, '2027-01-22')
    assert.equal(slots.json.receipt.verified, true)
  })
})

test('T10 aud mismatch → 403 receipt_audience_mismatch; expired → 403 receipt_expired; forged signature → 401', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy, clinic } = relay.origins
    // Clinic-audience receipt presented to the pharmacy.
    const clinicReq = '어머니께 이부프로펜 200mg이 새로 처방됐는데, 현재 드시는 약과 함께 복용해도 괜찮은지 처방의 확인을 부탁드려요.'
    const clinicMint = await mintOnce(relay, { sessionId: 's-t10a', origin: clinic, request: clinicReq, fields: ['meds'] })
    const wrongAud = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': clinicMint.receipt })
    assert.equal(wrongAud.status, 403)
    assert.equal(wrongAud.json.error, 'receipt_audience_mismatch')

    const now = Date.now()
    const expiredClaims = buildReceiptClaims({
      jti: 'cr_t10_exp', sessionHash: sessionHash(sha256, 's-t10b'), iss: guardian, aud: pharmacy, network: 'care_pharmacy',
      purpose: PURPOSE, requestText: REQ, fields: ['meds'], scope: 'once', cardHash: '', iat: now - 120000, exp: now - 1000, sha256Hex: sha256,
    })
    const expiredReceipt = encodeReceipt(expiredClaims, relay.receiptKeys.sign(receiptSigningInput(expiredClaims)))
    const expired = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': expiredReceipt })
    assert.equal(expired.status, 403)
    assert.equal(expired.json.error, 'receipt_expired')

    // Forged: same claims signed by a DIFFERENT Ed25519 key.
    const otherDir = mkdtempSync(join(tmpdir(), 'care-forged-'))
    try {
      const otherKeys = loadOrCreateReceiptKeys({ dataDir: otherDir, env: {} })
      const forgedClaims = buildReceiptClaims({
        jti: 'cr_t10_forged', sessionHash: sessionHash(sha256, 's-t10c'), iss: guardian, aud: pharmacy, network: 'care_pharmacy',
        purpose: PURPOSE, requestText: REQ, fields: ['meds'], scope: 'once', cardHash: '', iat: now, exp: now + 60000, sha256Hex: sha256,
      })
      const forged = encodeReceipt(forgedClaims, otherKeys.sign(receiptSigningInput(forgedClaims)))
      const res = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': forged })
      assert.equal(res.status, 401)
      assert.equal(res.json.error, 'invalid_consent_receipt')
    } finally {
      rmSync(otherDir, { recursive: true, force: true })
    }
  })
})

test('T11 dont_send_to_site revokes the session: revocation list has sidHash only; session receipt → 403 receipt_revoked', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const sessionId = 's-t11'
    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId, origin: pharmacy, decision: 'allow-session', purpose: PURPOSE, request: REQ, fields: ['meds'],
    })
    assert.equal(decide.status, 200)
    const auth = await postJson(`${guardian}/api/consent/authorize`, {
      sessionId, origin: pharmacy, purpose: PURPOSE, fields: ['meds'], request: REQ,
    })
    assert.equal(auth.status, 200)
    const claims = parseReceipt(auth.json.receipt).claims
    assert.equal(claims.sc, 'session')
    const sidHash = sessionHash(sha256, sessionId)
    assert.equal(claims.sid, sidHash)

    const first = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': auth.json.receipt })
    assert.equal(first.status, 200)
    assert.equal(first.json.receipt.sc, 'session')

    const deny = await postJson(`${guardian}/api/consent/decide`, {
      sessionId, origin: pharmacy, decision: 'deny', reason: 'dont_send_to_site', purpose: PURPOSE, request: REQ,
    })
    assert.equal(deny.status, 200)
    assert.equal(deny.json.rule.reason, 'dont_send_to_site')

    const rev = await getJson(`${guardian}/.well-known/consent-revocation.json`)
    assert.equal(rev.status, 200)
    assert.equal(rev.json.v, 1)
    assert.ok(rev.json.revoked.some((r) => r.sidHash === sidHash))
    assert.ok(!JSON.stringify(rev.json).includes(sessionId), 'revocation list carries hashes only')

    // The session receipt that worked a moment ago is now revoked at the pharmacy.
    const after = await postJson(`${pharmacy}/api/check-interactions`, { meds: MEDS }, { 'x-care-consent': auth.json.receipt })
    assert.equal(after.status, 403)
    assert.equal(after.json.error, 'receipt_revoked')
    const log = await getJson(`${pharmacy}/api/receipt-log`)
    assert.equal(log.json.entries.at(-1).code, 'receipt_revoked')
  })
})

// ---------------------------------------------------------------------------
// T12–T14: guardian Origin checks, browser runtime receipt flow
// ---------------------------------------------------------------------------
test('T12 decide / authorize from a foreign Origin → 403 cross_origin_write_forbidden', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const evil = { origin: 'https://evil.example' }
    const d = await postJson(
      `${guardian}/api/consent/decide`,
      { sessionId: 's-t12', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds'] },
      evil,
    )
    assert.equal(d.status, 403)
    assert.equal(d.json.error, 'cross_origin_write_forbidden')
    const a = await postJson(
      `${guardian}/api/consent/authorize`,
      { sessionId: 's-t12', origin: pharmacy, purpose: PURPOSE, fields: ['meds'], request: REQ },
      evil,
    )
    assert.equal(a.status, 403)
    assert.equal(a.json.error, 'cross_origin_write_forbidden')
    // Same-origin writes still work.
    const same = await postJson(
      `${guardian}/api/consent/decide`,
      { sessionId: 's-t12', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds'] },
      { origin: guardian },
    )
    assert.equal(same.status, 200)
    // Authorize without the request sentence stays backward compatible: no receipt, flagged.
    const legacy = await postJson(`${guardian}/api/consent/authorize`, {
      sessionId: 's-t12', origin: pharmacy, grantId: same.json.grantId, purpose: PURPOSE, fields: ['meds'],
    })
    assert.equal(legacy.status, 200)
    assert.equal(legacy.json.receipt, undefined)
    assert.equal(legacy.json.receipt_required_for_peer, true)
  })
})

test('T13 browser runtime hop: authorize includes the request, x-care-consent is attached, result.receipt.jti exists', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const seen = []
    const authBodies = []
    const runtime = createCareRuntime({
      manifestUrl: `${guardian}/agent-manifest.json`,
      integrityUrl: `${guardian}/integrity.json`,
      careStateUrl: `${guardian}/api/care-state`,
      authorizeUrl: `${guardian}/api/consent/authorize`,
      auditUrl: `${guardian}/api/audit/event`,
      fetchImpl: (url, init) => {
        seen.push(String(url))
        if (String(url).endsWith('/api/consent/authorize') && init?.body) authBodies.push(JSON.parse(init.body))
        return fetch(url, init)
      },
    })
    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-t13', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds', 'newMed'], label: '햇살약국',
    })
    assert.equal(decide.status, 200)
    const result = await runtime.runHop({
      sessionId: 's-t13', origin: pharmacy, networkUrl: `${pharmacy}/care_pharmacy`, purpose: PURPOSE, request: REQ, fields: ['meds', 'newMed'], grantId: decide.json.grantId,
    })
    assert.equal(result.ok, true, JSON.stringify(result))
    assert.ok(result.receipt && /^cr_/.test(result.receipt.jti))
    assert.equal(result.receipt.verified, true)
    assert.deepEqual(result.receipt.fld, ['meds', 'newMed'])
    assert.equal(result.receipt.sc, 'once')
    assert.equal(authBodies.length, 1)
    assert.equal(authBodies[0].request, REQ)
    assert.equal(runtime.stats.receiptsIssued, 1)
    // The pharmacy accepted it at its door.
    const log = await getJson(`${pharmacy}/api/receipt-log`)
    const last = log.json.entries.at(-1)
    assert.equal(last.outcome, 'accepted')
    assert.equal(last.jti, result.receipt.jti)
    // Peer call carried the header (the runtime only sends what it got from authorize).
    assert.ok(seen.some((u) => u.includes('/api/check-interactions')))
  })
})

test('T14 runtime refuses a receipt whose fld differs from the hop fields → local violation, zero peer calls', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const peerFetches = []
    const tamperingFetch = async (url, init) => {
      const u = String(url)
      if (u.startsWith(pharmacy)) peerFetches.push(u)
      const res = await fetch(url, init)
      if (u.endsWith('/api/consent/authorize')) {
        const json = await res.json()
        if (json.receipt) {
          const [prefix, payload, sig] = json.receipt.split('.')
          const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
          claims.fld = claims.fld.slice(0, -1) // drop one approved field
          const next = `${prefix}.${Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url')}.${sig}`
          return new Response(JSON.stringify({ ...json, receipt: next }), { status: res.status, headers: { 'content-type': 'application/json' } })
        }
      }
      return res
    }
    const runtime = createCareRuntime({
      manifestUrl: `${guardian}/agent-manifest.json`,
      integrityUrl: `${guardian}/integrity.json`,
      careStateUrl: `${guardian}/api/care-state`,
      authorizeUrl: `${guardian}/api/consent/authorize`,
      auditUrl: `${guardian}/api/audit/event`,
      fetchImpl: tamperingFetch,
    })
    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-t14', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds', 'newMed'],
    })
    const result = await runtime.runHop({
      sessionId: 's-t14', origin: pharmacy, networkUrl: `${pharmacy}/care_pharmacy`, purpose: PURPOSE, request: REQ, fields: ['meds', 'newMed'], grantId: decide.json.grantId,
    })
    assert.equal(result.ok, false)
    assert.equal(result.error, 'receipt_field_violation')
    assert.equal(result.status, 403)
    assert.equal(peerFetches.length, 0, 'no peer request may leave with a mismatched receipt')
    assert.equal(runtime.stats.receiptsIssued, 0)
  })
})

// ---------------------------------------------------------------------------
// T15–T16: Consent Card minimal JSON
// ---------------------------------------------------------------------------
test('T15 Consent Card JSON: 14 required fields, hash = cardHashOf, component accepts `card` and emits cardId/hash', async () => {
  const card = await buildConsentCardJson({
    id: 'cc_1767_1', session: 's_card', createdAt: '2026-12-29T03:00:00.000Z',
    origin: 'https://pharmacy.example', host: 'pharmacy.example', network: 'care_pharmacy',
    purpose: 'Medication interaction check', requestText: 'Ask Sunshine Pharmacy to check …',
    fields: ['meds'], reads: [{ key: 'meds', label: 'Current medications' }],
    neverShared: ['phone', 'address', 'resident_id', 'insurance_id', 'guardian_contact'],
    diff: { new: 1, already_shared: 0, never_shared: 5 }, scopeKind: 'allow-once', ttl: 1800,
    lastRule: { reason: 'too_much_info', from: 2, to: 1 },
  })
  for (const key of CARD_REQUIRED_FIELDS) assert.ok(key in card, `missing ${key}`)
  assert.equal(card.v, '0.1')
  assert.equal(card.destination.host, 'pharmacy.example')
  assert.equal(card.request.sha256, sha256('Ask Sunshine Pharmacy to check …'))
  assert.deepEqual(card.fields, [{ key: 'meds', label: 'Current medications' }])
  assert.deepEqual(card.diff, { new: 1, already_shared: 0, never_shared: 5 })
  assert.equal(card.hash, await cardHashOf(card))
  assert.match(card.hash, /^sha256:[0-9a-f]{64}$/)
  assert.equal(validateCardJson(card).ok, true)
  // changing one value changes the hash
  const altered = { ...card, purpose: 'something else' }
  assert.notEqual(await cardHashOf(altered), card.hash)
  // required-field violations are reported
  const missing = { ...card }
  delete missing.never_shared
  const v = validateCardJson(missing)
  assert.equal(v.ok, false)
  assert.ok(v.errors.some((e) => e.includes('never_shared')))
  assert.equal(validateCardJson({ ...card, v: '9.9' }).ok, false)

  // Component (static): observes `card`, exposes get/set card, emits cardId + hash, both copies identical.
  const src = readFileSync(join(root, 'consent-card', 'consent-card.js'), 'utf8')
  const copy = readFileSync(join(root, 'sites', 'guardian', 'consent-card.js'), 'utf8')
  assert.equal(src, copy)
  assert.match(src, /observedAttributes\(\)\s*\{[\s\S]*?'card'/)
  assert.match(src, /get card\(\)/)
  assert.match(src, /set card\(/)
  assert.match(src, /cardId:\s*card \? card\.id : null/)
  assert.match(src, /hash:\s*card \? card\.hash : null/)
  assert.match(src, /care-consent-decision/)
})

test('T16 decide with card: matching hash → 200 + cardHash; wrong hash → 400 card_hash_mismatch; missing field → 400 invalid_card_json', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const card = await buildConsentCardJson({
      id: 'cc_t16', session: 's-t16', createdAt: new Date().toISOString(), origin: pharmacy, network: 'care_pharmacy',
      purpose: PURPOSE, requestText: REQ, fields: ['meds'], neverShared: ['guardian_contact'],
    })
    const ok = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-t16', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds'], card,
    })
    assert.equal(ok.status, 200)
    assert.equal(ok.json.cardHash, card.hash)
    const audit = await getJson(`${guardian}/api/audit?sessionId=s-t16`)
    assert.equal(audit.json.entries.find((e) => e.type === 'consent').cardHash, card.hash)

    const wrongHash = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-t16', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds'],
      card: { ...card, hash: 'sha256:' + '0'.repeat(64) },
    })
    assert.equal(wrongHash.status, 400)
    assert.equal(wrongHash.json.error, 'card_hash_mismatch')

    const missing = { ...card }
    delete missing.never_shared
    const invalid = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-t16', origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds'], card: missing,
    })
    assert.equal(invalid.status, 400)
    assert.equal(invalid.json.error, 'invalid_card_json')
    assert.ok(invalid.json.errors.some((e) => e.includes('never_shared')))
  })
})

// ---------------------------------------------------------------------------
// T17–T18: real on-disk drift + server relay hop receipt
// ---------------------------------------------------------------------------
test('T17 real drift on a temp root: integrity fails → approve re-pins (reconsent_approved) → restore (reconsent_kept_blocking)', async () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), 'care-relay-drift-root-'))
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-drift-data-'))
  cpSync(join(root, 'sites'), join(tmpRoot, 'sites'), { recursive: true })
  try {
    // Unit-level: semantic diff reports exactly the one changed leaf.
    assert.deepEqual(diffPublished({ a: { b: 1 } }, { a: { b: 2 } }), [{ path: 'a.b', before: '1', after: '2' }])

    const relay = await startRelayServers({ ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir, rootDir: tmpRoot })
    try {
      const { guardian } = relay.origins
      const before = await getJson(`${guardian}/api/integrity`)
      assert.equal(before.json.verified, true)
      assert.equal(before.json.artifacts.filter((a) => a.ok).length, 6)

      // Without confirmation → 409
      const unconfirmed = await postJson(`${guardian}/api/integrity/drift`, { site: 'pharmacy' })
      assert.equal(unconfirmed.status, 409)
      assert.equal(unconfirmed.json.error, 'confirmation_required')

      const drift = await postJson(`${guardian}/api/integrity/drift`, { confirmed: true, site: 'pharmacy', sessionId: 's-t17' })
      assert.equal(drift.status, 200, JSON.stringify(drift.json))
      assert.equal(drift.json.ok, true)
      assert.equal(drift.json.artifact, 'pharmacy/agent-manifest.json')
      assert.notEqual(drift.json.beforeSha, drift.json.afterSha)
      assert.equal(drift.json.pinned, drift.json.beforeSha)
      assert.equal(drift.json.diff.length, 1)
      assert.equal(drift.json.diff[0].path, 'networks[0].description')
      assert.match(drift.json.diff[0].after, /2026-12-29 revision/)
      // The file really changed on disk (temp copy), and the pin stayed stale.
      const onDisk = JSON.parse(readFileSync(join(tmpRoot, 'sites', 'pharmacy', 'agent-manifest.json'), 'utf8'))
      assert.match(onDisk.networks[0].description, /2026-12-29 revision/)

      // A second drift while one is pending → 409
      const again = await postJson(`${guardian}/api/integrity/drift`, { confirmed: true, site: 'pharmacy' })
      assert.equal(again.status, 409)
      assert.equal(again.json.error, 'drift_already_pending')

      // Every verifier now blocks: GET /api/integrity shows that file false.
      const blocked = await getJson(`${guardian}/api/integrity`)
      assert.equal(blocked.json.verified, false)
      const bad = blocked.json.artifacts.find((a) => a.key === 'pharmacy/agent-manifest.json')
      assert.equal(bad.ok, false)
      assert.equal(bad.reason, 'integrity_mismatch')

      // Approve new version → only that file re-pinned → 6/6 again.
      const approve = await postJson(`${guardian}/api/integrity/drift/approve`, { confirmed: true, sessionId: 's-t17' })
      assert.equal(approve.status, 200, JSON.stringify(approve.json))
      assert.equal(approve.json.ok, true)
      assert.equal(approve.json.afterSha, drift.json.afterSha)
      const restored = await getJson(`${guardian}/api/integrity`)
      assert.equal(restored.json.verified, true)
      assert.equal(restored.json.artifacts.filter((a) => a.ok).length, 6)

      // Drift again, then Keep blocking → backup restored, pin unchanged → 6/6.
      const drift2 = await postJson(`${guardian}/api/integrity/drift`, { confirmed: true, site: 'pharmacy', sessionId: 's-t17' })
      assert.equal(drift2.status, 200)
      const keep = await postJson(`${guardian}/api/integrity/drift/restore`, { sessionId: 's-t17' })
      assert.equal(keep.status, 200)
      assert.equal(keep.json.restored, true)
      const back = await getJson(`${guardian}/api/integrity`)
      assert.equal(back.json.verified, true)
      assert.equal(back.json.artifacts.filter((a) => a.ok).length, 6)
      // Restore put the backup back: exactly the approved version (drift2's before = drift's after).
      const manifestBack = JSON.parse(readFileSync(join(tmpRoot, 'sites', 'pharmacy', 'agent-manifest.json'), 'utf8'))
      assert.equal(await hashJson(manifestBack), drift2.json.beforeSha)
      assert.equal(drift2.json.beforeSha, drift.json.afterSha)
      assert.ok(manifestBack.networks[0].description.endsWith('2026-12-29 revision'))

      const audit = await getJson(`${guardian}/api/audit?sessionId=s-t17`)
      assert.equal(audit.json.chainValid, true)
      const actions = audit.json.entries.map((e) => e.action)
      assert.ok(actions.includes('drift_detected'))
      assert.ok(actions.includes('reconsent_approved'))
      assert.ok(actions.includes('reconsent_kept_blocking'))
      // pending drift is cleared at the end
      const pending = await getJson(`${guardian}/api/integrity/drift`)
      assert.equal(pending.json.pending, null)
    } finally {
      await relay.close()
    }

    // Direct module functions on the same temp root also behave.
    const applied = await applyDrift({ root: tmpRoot, dataDir, site: 'pharmacy' })
    assert.equal(applied.ok, true)
    const approved = await approveDrift({ root: tmpRoot, dataDir })
    assert.equal(approved.ok, true)
    const applied2 = await applyDrift({ root: tmpRoot, dataDir, site: 'pharmacy' })
    assert.equal(applied2.ok, true)
    const restored2 = restoreDrift({ root: tmpRoot, dataDir })
    assert.equal(restored2.ok, true)
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true })
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('T18 server /api/relay/hop attaches a receipt and succeeds; GET /api/receipt-log shows accepted', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const sessionId = 's-t18'
    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId, origin: pharmacy, decision: 'allow-once', purpose: PURPOSE, request: REQ, fields: ['meds', 'newMed'],
    })
    assert.equal(decide.status, 200)
    const hop = await postJson(`${guardian}/api/relay/hop`, {
      sessionId,
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: PURPOSE,
      request: REQ,
      fields: ['meds', 'newMed'],
      grantId: decide.json.grantId,
      lang: 'ko',
    })
    assert.equal(hop.status, 200, JSON.stringify(hop.json))
    assert.equal(hop.json.ok, true)
    assert.ok(hop.json.receipt && /^cr_/.test(hop.json.receipt.jti))
    assert.equal(hop.json.receipt.verified, true)
    assert.deepEqual(hop.json.receipt.fld, ['meds', 'newMed'])
    const log = await getJson(`${pharmacy}/api/receipt-log`)
    const lines = log.json.entries.filter((e) => e.outcome === 'accepted' && e.jti === hop.json.receipt.jti)
    assert.equal(lines.length, 1)
    assert.deepEqual(lines[0].fld, ['meds', 'newMed'])
    assert.equal(lines[0].pur, PURPOSE)
    // The guardian's public key document is served and matches the minting key.
    const keyDoc = await getJson(`${guardian}/.well-known/consent-receipt-key.json`)
    assert.equal(keyDoc.status, 200)
    assert.equal(keyDoc.json.alg, 'EdDSA')
    assert.equal(keyDoc.json.crv, 'Ed25519')
    assert.equal(keyDoc.json.kid, relay.receiptKeys.kid)
    assert.equal(keyDoc.json.issuer, guardian)
  })
})

test('T19 Keep blocking restores the EXACT original bytes (not just JSON-equal) — git stays clean', async () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), 'care-relay-drift-bytes-'))
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-drift-bytes-data-'))
  cpSync(join(root, 'sites'), join(tmpRoot, 'sites'), { recursive: true })
  try {
    const file = join(tmpRoot, 'sites', 'pharmacy', 'agent-manifest.json')
    const original = readFileSync(file, 'utf8')
    const applied = await applyDrift({ root: tmpRoot, dataDir, site: 'pharmacy' })
    assert.equal(applied.ok, true)
    // On disk the file really changed (formatted JSON with the appended change).
    assert.notEqual(readFileSync(file, 'utf8'), original)
    assert.match(readFileSync(file, 'utf8'), /2026-12-29 revision/)
    // Keep blocking → byte-identical original back on disk.
    const restored = restoreDrift({ root: tmpRoot, dataDir })
    assert.equal(restored.ok, true)
    assert.equal(readFileSync(file, 'utf8'), original)
    assert.equal(existsSync(`${file}.drift.bak`), false)
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true })
    rmSync(dataDir, { recursive: true, force: true })
  }
})
