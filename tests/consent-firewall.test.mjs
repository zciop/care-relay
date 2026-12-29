import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { startRelayServers } from '../server/index.mjs'
import {
  REJECTION_REASONS,
  applyRejectionRule,
  computeConsentDiff,
  createConsentRegistry,
  sha256,
  verifyAuditChain,
  appendAuditEntry,
} from '../shared/policy.mjs'

async function withRelay(fn) {
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-fw-'))
  const relay = await startRelayServers({ ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir })
  try {
    await fn(relay)
  } finally {
    await relay.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

async function postJson(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return { status: res.status, json: await res.json().catch(() => null) }
}

async function getJson(url) {
  const res = await fetch(url)
  return { status: res.status, json: await res.json().catch(() => null) }
}

const ORIGINS = ['https://sunshine-pharmacy.example', 'https://green-clinic.example']
const PURPOSE = '복약 상호작용 확인'
const REQUEST = '어머니가 새로 처방받은 이부프로펜 200mg과 현재 복용약의 상호작용 확인을 부탁드려요.'

test('pure-JS sha256 matches the known vector (browser-safe hashing)', () => {
  assert.equal(sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  assert.equal(sha256(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  assert.equal(sha256('a'.repeat(1000)).length, 64)
})

test('F2 computeConsentDiff: new this time / already shared with this site / never shared', () => {
  const diff = computeConsentDiff({
    previousFields: ['meds'],
    requestedFields: ['meds', 'newMed'],
    neverSharedFields: ['보호자 연락처', '집 주소', '주민등록번호', '건강보험증 번호', '비밀번호 · 결제 정보'],
  })
  assert.deepEqual(diff.newFields, ['newMed'])
  assert.deepEqual(diff.knownFields, ['meds'])
  assert.equal(diff.summary.new, 1)
  assert.equal(diff.summary.alreadyShared, 1)
  assert.equal(diff.summary.neverShared, 5)
  assert.deepEqual(diff.neverSharedFields.length, 5)

  // First request ever to this site: everything is new.
  const first = computeConsentDiff({ previousFields: [], requestedFields: ['meds', 'newMed'], neverSharedFields: ['x'] })
  assert.equal(first.summary.new, 2)
  assert.equal(first.summary.alreadyShared, 0)
})

test('F3 applyRejectionRule: "too much information" reduces the suggested fields of the next card', () => {
  assert.deepEqual(REJECTION_REASONS, ['too_much_info', 'dont_send_to_site', 'not_now'])
  const reduced = applyRejectionRule({ reason: 'too_much_info', suggestedFields: ['meds', 'newMed'] })
  assert.deepEqual(reduced.fields, ['meds'])
  assert.equal(reduced.reduced, true)
  assert.equal(reduced.rule.from, 2)
  assert.equal(reduced.rule.to, 1)

  const four = applyRejectionRule({ reason: 'too_much_info', suggestedFields: ['a', 'b', 'c', 'd'] })
  assert.deepEqual(four.fields, ['a', 'b'])

  for (const reason of ['', 'not_now', 'dont_send_to_site']) {
    const same = applyRejectionRule({ reason, suggestedFields: ['meds', 'newMed'] })
    assert.deepEqual(same.fields, ['meds', 'newMed'])
    assert.equal(same.reduced, false)
  }
})

test('F1 Delegation Firewall: purpose + field binding on a one-time grant', () => {
  const registry = createConsentRegistry()
  const allowedOrigins = ORIGINS
  const g = registry.decide({
    sessionId: 'fw-1',
    origin: ORIGINS[0],
    decision: 'allow-once',
    purpose: PURPOSE,
    fields: ['meds', 'newMed'],
    allowedOrigins,
  })
  assert.equal(g.ok, true)
  assert.deepEqual(g.fields, ['meds', 'newMed'])

  // Purpose mismatch → blocked, grant not consumed.
  const wrongPurpose = registry.authorize({
    sessionId: 'fw-1',
    origin: ORIGINS[0],
    grantId: g.grantId,
    purpose: '처방 확인',
    fields: ['meds'],
    allowedOrigins,
  })
  assert.equal(wrongPurpose.allowed, false)
  assert.equal(wrongPurpose.reason, 'purpose_mismatch')

  // Field outside the card → blocked, grant not consumed.
  const wrongField = registry.authorize({
    sessionId: 'fw-1',
    origin: ORIGINS[0],
    grantId: g.grantId,
    purpose: PURPOSE,
    fields: ['meds', 'guardian_contact'],
    allowedOrigins,
  })
  assert.equal(wrongField.allowed, false)
  assert.equal(wrongField.reason, 'field_not_allowed')
  assert.deepEqual(wrongField.denied, ['guardian_contact'])
  assert.deepEqual(wrongField.allowedFields, ['meds', 'newMed'])

  // Same purpose + subset of fields → allowed and consumed.
  const ok = registry.authorize({
    sessionId: 'fw-1',
    origin: ORIGINS[0],
    grantId: g.grantId,
    purpose: PURPOSE,
    fields: ['meds'],
    allowedOrigins,
  })
  assert.equal(ok.allowed, true)
  assert.equal(ok.scope, 'once')
})

test('F1 Delegation Firewall: re-delegation can only shrink the scope (scope_escalation) and is audited with parentGrantId', () => {
  const registry = createConsentRegistry()
  const allowedOrigins = ORIGINS
  const parent = registry.decide({
    sessionId: 'fw-2',
    origin: ORIGINS[0],
    decision: 'allow-once',
    purpose: PURPOSE,
    fields: ['meds', 'newMed'],
    allowedOrigins,
  })

  // Wider fields than the parent grant → scope_escalation.
  const wider = registry.decide({
    sessionId: 'fw-2',
    origin: ORIGINS[1],
    decision: 'delegate',
    purpose: PURPOSE,
    fields: ['meds', 'newMed', 'guardian_contact'],
    parentGrantId: parent.grantId,
    allowedOrigins,
  })
  assert.equal(wider.ok, false)
  assert.equal(wider.error, 'scope_escalation')
  assert.deepEqual(wider.escalated, ['guardian_contact'])

  // Different purpose → purpose_mismatch.
  const wrongPurpose = registry.decide({
    sessionId: 'fw-2',
    origin: ORIGINS[1],
    decision: 'delegate',
    purpose: '처방 확인',
    fields: ['meds'],
    parentGrantId: parent.grantId,
    allowedOrigins,
  })
  assert.equal(wrongPurpose.ok, false)
  assert.equal(wrongPurpose.error, 'purpose_mismatch')

  // Same or narrower fields → allowed, linked to the parent grant.
  const same = registry.decide({
    sessionId: 'fw-2',
    origin: ORIGINS[1],
    decision: 'delegate',
    purpose: PURPOSE,
    fields: ['meds', 'newMed'],
    parentGrantId: parent.grantId,
    allowedOrigins,
  })
  assert.equal(same.ok, true)
  assert.equal(same.parentGrantId, parent.grantId)
  assert.equal(same.scope, 'once')

  const delegated = registry.authorize({
    sessionId: 'fw-2',
    origin: ORIGINS[1],
    grantId: same.grantId,
    purpose: PURPOSE,
    fields: ['meds'],
    allowedOrigins,
  })
  assert.equal(delegated.allowed, true)
  assert.equal(delegated.parentGrantId, parent.grantId)

  // Unknown parent grant → invalid_parent_grant.
  const orphan = registry.decide({
    sessionId: 'fw-2',
    origin: ORIGINS[1],
    decision: 'delegate',
    purpose: PURPOSE,
    fields: ['meds'],
    parentGrantId: 'g_missing',
    allowedOrigins,
  })
  assert.equal(orphan.error, 'invalid_parent_grant')

  // The audit hash chain carries parentGrantId when present (and stays valid).
  const entries = []
  appendAuditEntry(entries, { type: 'consent', sessionId: 'fw-2', decision: 'allow-once', outcome: 'allowed' })
  appendAuditEntry(entries, { type: 'hop', sessionId: 'fw-2', decision: 'once', outcome: 'ok', parentGrantId: parent.grantId })
  assert.equal(verifyAuditChain(entries).valid, true)
  const tampered = JSON.parse(JSON.stringify(entries))
  tampered[1].parentGrantId = 'g_other'
  assert.equal(verifyAuditChain(tampered).valid, false)
})

test('F3 rejection reasons become session rules: too_much_info, dont_send_to_site, not_now', () => {
  const registry = createConsentRegistry()
  const allowedOrigins = ORIGINS

  // not_now → nothing stored (not denied, no rule)
  const notNow = registry.decide({ sessionId: 'fw-3', origin: ORIGINS[0], decision: 'deny', reason: 'not_now', allowedOrigins })
  assert.equal(notNow.ok, true)
  assert.equal(notNow.reason, 'not_now')
  let sess = registry.getSession('fw-3')
  assert.deepEqual(sess.rules, [])
  assert.deepEqual(sess.denied, [])

  // too_much_info → rule remembered for that site
  const tooMuch = registry.decide({ sessionId: 'fw-3', origin: ORIGINS[0], decision: 'deny', reason: 'too_much_info', allowedOrigins })
  assert.equal(tooMuch.rule.reason, 'too_much_info')
  sess = registry.getSession('fw-3')
  assert.deepEqual(sess.rules.map((r) => `${r.origin}:${r.reason}`), [`${ORIGINS[0]}:too_much_info`])
  // After too_much_info the user can still approve a new card.
  const approve = registry.decide({
    sessionId: 'fw-3',
    origin: ORIGINS[0],
    decision: 'allow-once',
    purpose: PURPOSE,
    fields: ['meds'],
    allowedOrigins,
  })
  assert.equal(approve.ok, true)
  assert.equal(
    registry.authorize({ sessionId: 'fw-3', origin: ORIGINS[0], grantId: approve.grantId, purpose: PURPOSE, fields: ['meds'], allowedOrigins }).allowed,
    true,
  )

  // dont_send_to_site → that origin is auto-denied for the rest of the session
  const dontSend = registry.decide({ sessionId: 'fw-4', origin: ORIGINS[0], decision: 'deny', reason: 'dont_send_to_site', allowedOrigins })
  assert.equal(dontSend.rule.reason, 'dont_send_to_site')
  const blocked = registry.authorize({ sessionId: 'fw-4', origin: ORIGINS[0], allowedOrigins })
  assert.equal(blocked.allowed, false)
  assert.equal(blocked.reason, 'deny_by_user_rule')
  // Even a fresh allow-once grant cannot override the rejection rule.
  registry.decide({ sessionId: 'fw-4', origin: ORIGINS[0], decision: 'allow-once', purpose: PURPOSE, fields: ['meds'], allowedOrigins })
  assert.equal(registry.authorize({ sessionId: 'fw-4', origin: ORIGINS[0], purpose: PURPOSE, fields: ['meds'], allowedOrigins }).reason, 'deny_by_user_rule')
  // Another site is unaffected.
  assert.equal(registry.authorize({ sessionId: 'fw-4', origin: ORIGINS[1], allowedOrigins }).reason, 'consent_required')
  // Session reset clears the rule.
  registry.resetSession('fw-4')
  assert.equal(registry.getSession('fw-4').rules.length, 0)
})

test('F3 over HTTP: rejection reason → session rule → next hop blocked without a card and audited deny_by_user_rule; too_much_info recorded; not_now not stored', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const sid = 's-fw-http'

    // not_now stores nothing
    const notNow = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: sid,
      origin: pharmacy,
      decision: 'deny',
      reason: 'not_now',
      purpose: PURPOSE,
      request: REQUEST,
    })
    assert.equal(notNow.status, 200)
    let sess = await getJson(`${guardian}/api/session?sessionId=${sid}`)
    assert.deepEqual(sess.json.session.rules, [])
    assert.deepEqual(sess.json.session.denied, [])

    // too_much_info → rule stored, next card suggests fewer fields (client helper) and session carries the rule
    const tooMuch = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: sid,
      origin: pharmacy,
      decision: 'deny',
      reason: 'too_much_info',
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(tooMuch.status, 200)
    sess = await getJson(`${guardian}/api/session?sessionId=${sid}`)
    assert.equal(sess.json.session.rules.length, 1)
    assert.equal(sess.json.session.rules[0].reason, 'too_much_info')

    // dont_send_to_site → the next hop for this origin is refused without any consent
    const dontSend = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: sid,
      origin: pharmacy,
      decision: 'deny',
      reason: 'dont_send_to_site',
      purpose: PURPOSE,
      request: REQUEST,
    })
    assert.equal(dontSend.json.rule.reason, 'dont_send_to_site')

    const hop = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: sid,
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(hop.status, 403)
    assert.equal(hop.json.error, 'deny_by_user_rule')

    const audit = await getJson(`${guardian}/api/audit?sessionId=${sid}`)
    assert.equal(audit.json.chainValid, true)
    const blocked = audit.json.entries.find((e) => e.type === 'hop' && e.error === 'deny_by_user_rule')
    assert.ok(blocked)
    assert.equal(blocked.outcome, 'blocked')
    // The too_much_info deny is in the audit with its reason.
    const deniedEntries = audit.json.entries.filter((e) => e.type === 'consent' && e.outcome === 'denied')
    assert.ok(deniedEntries.some((e) => e.error === 'too_much_info'))
    assert.ok(deniedEntries.some((e) => e.error === 'dont_send_to_site'))
    // The deny click itself is always audited; not_now stored no session rule/deny.
    assert.ok(deniedEntries.some((e) => e.error === 'not_now'))
  })
})

test('F1 over HTTP: purpose-bound session consent, field binding, purpose_mismatch and delegated grant with parentGrantId in the audit log', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy, clinic } = relay.origins
    const sid = 's-fw-hop'

    // Session consent bound to fields + purpose.
    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: sid,
      origin: pharmacy,
      decision: 'allow-session',
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(decide.status, 200)
    assert.deepEqual(decide.json.fields, ['meds', 'newMed'])

    // Same origin + same purpose → allowed; shared fields tracked for the consent diff.
    const hopOk = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: sid,
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(hopOk.status, 200)

    // Different purpose for the same session → purpose_mismatch (audited blocked).
    const wrongPurpose = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: sid,
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: '처방 확인',
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(wrongPurpose.status, 403)
    assert.equal(wrongPurpose.json.error, 'purpose_mismatch')

    // Field outside the approved card → field_not_allowed (grant not consumed).
    const clinicGrant = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: sid,
      origin: clinic,
      decision: 'allow-once',
      purpose: '처방·복약 지도 확인',
      request: REQUEST,
      fields: ['meds'],
    })
    assert.equal(clinicGrant.status, 200)
    const wrongField = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: sid,
      origin: clinic,
      networkUrl: `${clinic}/care_clinic`,
      purpose: '처방·복약 지도 확인',
      request: REQUEST,
      fields: ['meds', 'newMed'],
      grantId: clinicGrant.json.grantId,
    })
    assert.equal(wrongField.status, 403)
    assert.equal(wrongField.json.error, 'field_not_allowed')
    assert.deepEqual(wrongField.json.denied, ['newMed'])
    // Narrowing to the approved field with the same grant succeeds.
    const clinicHop = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: sid,
      origin: clinic,
      networkUrl: `${clinic}/care_clinic`,
      purpose: '처방·복약 지도 확인',
      request: REQUEST,
      fields: ['meds'],
      grantId: clinicGrant.json.grantId,
    })
    assert.equal(clinicHop.status, 200, JSON.stringify(clinicHop.json))

    const sess = await getJson(`${guardian}/api/session?sessionId=${sid}`)
    assert.deepEqual(sess.json.session.shared[pharmacy], ['meds', 'newMed'])
    assert.equal(sess.json.session.consents[0].purpose, PURPOSE)
    assert.deepEqual(sess.json.session.consents[0].fields, ['meds', 'newMed'])

    // Re-delegation: parent allow-once grant for the pharmacy → delegate to the clinic.
    const parent = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-fw-del',
      origin: pharmacy,
      decision: 'allow-once',
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(parent.status, 200)

    const escalate = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-fw-del',
      origin: clinic,
      decision: 'delegate',
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed', 'guardian_contact'],
      parentGrantId: parent.json.grantId,
    })
    assert.equal(escalate.status, 400)
    assert.equal(escalate.json.error, 'scope_escalation')

    const delegated = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-fw-del',
      origin: clinic,
      decision: 'delegate',
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds'],
      parentGrantId: parent.json.grantId,
    })
    assert.equal(delegated.status, 200)
    assert.equal(delegated.json.parentGrantId, parent.json.grantId)

    const hop = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: 's-fw-del',
      origin: clinic,
      networkUrl: `${clinic}/care_clinic`,
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds'],
      grantId: delegated.json.grantId,
    })
    assert.equal(hop.status, 200, JSON.stringify(hop.json))
    assert.equal(hop.json.consentScope, 'once')
    assert.equal(hop.json.parentGrantId, parent.json.grantId)

    const audit = await getJson(`${guardian}/api/audit?sessionId=s-fw-del`)
    assert.equal(audit.json.chainValid, true)
    const hopEntry = audit.json.entries.find((e) => e.type === 'hop' && e.outcome === 'ok')
    assert.equal(hopEntry.parentGrantId, parent.json.grantId)
    const delEntry = audit.json.entries.find((e) => e.type === 'consent' && e.decision === 'delegate')
    assert.equal(delEntry.parentGrantId, parent.json.grantId)
    assert.deepEqual(delEntry.fields, ['meds'])
  })
})

test('F2 over HTTP: second request to the same site reports fields as already shared', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const sid = 's-fw-diff'
    await postJson(`${guardian}/api/consent/decide`, {
      sessionId: sid,
      origin: pharmacy,
      decision: 'allow-session',
      purpose: '다음 조제·수령 시간 확인',
      request: '다음 조제 날짜와 약국에서 받을 수 있는 시간을 알려 주세요.',
      fields: ['meds'],
    })
    const hop = await postJson(`${guardian}/api/relay/hop`, {
      sessionId: sid,
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: '다음 조제·수령 시간 확인',
      request: '다음 조제 날짜와 약국에서 받을 수 있는 시간을 알려 주세요.',
      fields: ['meds'],
    })
    assert.equal(hop.status, 200)
    const sess = await getJson(`${guardian}/api/session?sessionId=${sid}`)
    const shared = sess.json.session.shared[pharmacy]
    const diff = computeConsentDiff({ previousFields: shared, requestedFields: ['meds', 'newMed'], neverSharedFields: ['집 주소'] })
    assert.equal(diff.summary.alreadyShared, 1)
    assert.equal(diff.summary.new, 1)
  })
})
