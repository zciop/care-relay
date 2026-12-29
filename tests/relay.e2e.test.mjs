import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { startRelayServers } from '../server/index.mjs'

async function withRelay(fn) {
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-test-'))
  const relay = await startRelayServers({ ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir })
  try {
    await fn(relay)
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

function pharmacyHop(relay, overrides = {}) {
  return {
    sessionId: 's-test',
    origin: relay.origins.pharmacy,
    networkUrl: `${relay.origins.pharmacy}/care_pharmacy`,
    purpose: '복약 상호작용 확인',
    request: '어머니가 새로 처방받은 이부프로펜 200mg과 현재 복용약(암로디핀 5mg, 메트포르민 500mg)의 상호작용 확인을 부탁드려요.',
    fields: ['meds', 'newMed'],
    ...overrides,
  }
}

test('three sites publish manifest / network / links with CORS; guardian manifest lists live peer origins', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy, clinic } = relay.origins

    // Pharmacy published files
    const pManifest = await getJson(`${pharmacy}/agent-manifest.json`)
    assert.equal(pManifest.status, 200)
    assert.equal(pManifest.headers.get('access-control-allow-origin'), '*')
    assert.equal(pManifest.json.networks[0].name, 'care_pharmacy')
    assert.deepEqual(pManifest.json.allowed_peers, [])

    const pNet = await getJson(`${pharmacy}/care_pharmacy.network.json`)
    assert.equal(pNet.status, 200)
    assert.equal(pNet.json.tools[0].name, 'care_pharmacy')
    assert.ok(pNet.json.tools.some((t) => t.toolbox === 'pharmacy_check_interactions'))

    const cManifest = await getJson(`${clinic}/agent-manifest.json`)
    assert.equal(cManifest.json.networks[0].name, 'care_clinic')

    // Guardian dynamic manifest + links + network point at the live origins
    const gManifest = await getJson(`${guardian}/agent-manifest.json`)
    assert.deepEqual(gManifest.json.allowed_peers, [pharmacy, clinic])
    assert.equal(gManifest.json.peer_policy.mode, 'closed')
    assert.deepEqual(gManifest.json.sly_data.allow.care_pharmacy, ['meds', 'newMed'])
    assert.equal(gManifest.json.sly_data.default, 'deny')

    const links = await getJson(`${guardian}/links.json`)
    assert.equal(links.json.networks.care_relay.pharmacy, `${pharmacy}/care_pharmacy`)
    assert.equal(links.json.networks.care_relay.clinic, `${clinic}/care_clinic`)

    const netRes = await fetch(`${guardian}/care_relay.network.json`)
    const netText = await netRes.text()
    assert.ok(netText.includes(`${pharmacy}/care_pharmacy`))
    assert.ok(netText.includes(`${clinic}/care_clinic`))
    assert.ok(!netText.includes('sunshine-pharmacy.example'))

    // Static pages + UI assets + CORS preflight
    const page = await fetch(`${guardian}/`)
    assert.equal(page.status, 200)
    assert.match(await page.text(), /돌봄 릴레이/)
    assert.equal((await fetch(`${guardian}/app.js`)).status, 200)
    assert.equal((await fetch(`${guardian}/consent-card.js`)).status, 200)
    assert.equal((await fetch(`${pharmacy}/care_pharmacy`)).status, 200)
    assert.equal((await fetch(`${clinic}/care_clinic`)).status, 200)

    const preflight = await fetch(`${pharmacy}/api/check-interactions`, { method: 'OPTIONS' })
    assert.equal(preflight.status, 204)
    assert.equal(preflight.headers.get('access-control-allow-origin'), '*')

    // Site APIs
    const pState = await getJson(`${pharmacy}/api/pharmacy-state`)
    assert.equal(pState.json.state.name, '햇살약국')
    const cState = await getJson(`${clinic}/api/clinic-state`)
    assert.equal(cState.json.state.name, '푸른동네의원')

    // v3: the peers check a consent receipt at their own door. A direct call
    // with no x-care-consent header is refused with 403 consent_receipt_required
    // (receipt-bearing calls are covered in tests/receipt.test.mjs, T7).
    const check = await postJson(`${pharmacy}/api/check-interactions`, {
      meds: [{ name: '암로디핀' }, { name: '이부프로펜', newlyPrescribed: true }],
      newMed: { name: '이부프로펜' },
    })
    assert.equal(check.status, 403)
    assert.equal(check.json.error, 'consent_receipt_required')
    const slots = await postJson(`${pharmacy}/api/list-pickup-slots`, {})
    assert.equal(slots.status, 403)
    assert.equal(slots.json.error, 'consent_receipt_required')
    const clinicCheck = await postJson(`${clinic}/api/request-prescriber-check`, {
      meds: [{ name: '이부프로펜', dose: '200mg', newlyPrescribed: true }],
      newMed: { name: '이부프로펜', dose: '200mg' },
      question: '괜찮을까요?',
    })
    assert.equal(clinicCheck.status, 403)
    assert.equal(clinicCheck.json.error, 'consent_receipt_required')
  })
})

test('consent is required before any hop, and peer policy / sly_data / request text are enforced', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins

    // 1. No consent -> refused
    const noConsent = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, { sessionId: 's-none' }))
    assert.equal(noConsent.status, 403)
    assert.equal(noConsent.json.error, 'consent_required')

    // 2. Consent decision for an origin that is not in allowed_peers -> refused
    const badOrigin = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-none',
      origin: 'https://evil.example',
      decision: 'allow-once',
      purpose: 'x',
      request: '상호작용 확인',
    })
    assert.equal(badOrigin.status, 403)
    assert.equal(badOrigin.json.error, 'peer_not_allowed')

    // 3. Hop to an origin outside allowed_peers -> blocked + audited
    const badHop = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-none',
      origin: 'https://evil.example',
      networkUrl: 'https://evil.example/care_pharmacy',
    }))
    assert.equal(badHop.status, 403)
    assert.equal(badHop.json.error, 'peer_not_allowed')

    // 4. origin parameter must match networkUrl's origin
    const mismatch = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-none',
      origin: relay.origins.pharmacy,
      networkUrl: `${relay.origins.clinic}/care_clinic`,
    }))
    assert.equal(mismatch.status, 403)
    assert.equal(mismatch.json.error, 'origin_mismatch')

    // 5. Private info in the request text is refused at the consent card API too
    const leak = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-leak',
      origin: relay.origins.pharmacy,
      decision: 'allow-once',
      purpose: '복약 상호작용 확인',
      request: '010-1234-5678로 연락 주세요',
    })
    assert.equal(leak.status, 400)
    assert.equal(leak.json.error, 'private_info_in_request')

    // 6. Allow once, then try to read a field that is not on the card -> refused, grant kept
    const once = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-fields',
      origin: relay.origins.pharmacy,
      decision: 'allow-once',
      purpose: '복약 상호작용 확인',
      request: pharmacyHop(relay).request,
      label: '햇살약국 · Care Pharmacy',
    })
    assert.equal(once.status, 200)
    assert.equal(once.json.allowed, true)
    assert.equal(once.json.scope, 'once')

    const deniedRead = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-fields',
      grantId: once.json.grantId,
      fields: ['meds', 'guardian_contact'],
    }))
    assert.equal(deniedRead.status, 403)
    assert.equal(deniedRead.json.error, 'read_not_allowed')
    assert.deepEqual(deniedRead.json.allowedFields, ['meds', 'newMed'])

    const noFields = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-fields',
      grantId: once.json.grantId,
      fields: [],
    }))
    assert.equal(noFields.status, 403)
    assert.equal(noFields.json.error, 'fields_required')

    // Grant wasn't burned by the invalid attempts -> the valid hop succeeds
    const ok = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-fields',
      grantId: once.json.grantId,
    }))
    assert.equal(ok.status, 200)
    assert.equal(ok.json.ok, true)
  })
})

test('pharmacy hop (allow once): peer network loads by URL, runs tools, returns synthetic findings; grant is single-use', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins
    const req = pharmacyHop(relay).request
    const decision = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-pharm',
      origin: relay.origins.pharmacy,
      decision: 'allow-once',
      purpose: '복약 상호작용 확인',
      request: req,
      label: '햇살약국 · Care Pharmacy',
    })
    assert.equal(decision.json.scope, 'once')

    const hop = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-pharm',
      grantId: decision.json.grantId,
    }))
    assert.equal(hop.status, 200)
    assert.equal(hop.json.ok, true)
    assert.equal(hop.json.origin, relay.origins.pharmacy)
    assert.equal(hop.json.network, 'care_pharmacy')
    assert.equal(hop.json.consentScope, 'once')
    assert.deepEqual(hop.json.fields, ['meds', 'newMed'])
    assert.deepEqual(hop.json.actionsCalled, ['check_interactions'])
    assert.match(hop.json.reply, /확인이 필요한 조합이 1건/)
    assert.equal(hop.json.facts.findings.length, 1)
    assert.deepEqual(hop.json.facts.findings[0].pair, ['암로디핀', '이부프로펜'])
    // private context never reaches the reply / facts
    const all = JSON.stringify(hop.json)
    assert.ok(!all.includes('돌봄길'))
    assert.ok(!all.includes('주민등록'))

    // Reusing the same allow-once grant is refused
    const replay = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId: 's-pharm',
      grantId: decision.json.grantId,
    }))
    assert.equal(replay.status, 403)
    assert.equal(replay.json.error, 'grant_used')
  })
})

test('allow-session is remembered per origin only: clinic twice without a card, pharmacy asks again', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins
    const sessionId = 's-session'
    const clinicReq = '어머니께 이부프로펜 200mg이 새로 처방됐는데, 현재 드시는 약과 함께 복용해도 괜찮은지 처방의 확인을 부탁드려요.'

    const decideClinic = await postJson(`${guardian}/api/consent/decide`, {
      sessionId,
      origin: relay.origins.clinic,
      decision: 'allow-session',
      purpose: '처방·복약 지도 확인',
      request: clinicReq,
      label: '푸른동네의원 · Care Clinic',
    })
    assert.equal(decideClinic.json.scope, 'session')

    const hopPayload = {
      sessionId,
      origin: relay.origins.clinic,
      networkUrl: `${relay.origins.clinic}/care_clinic`,
      purpose: '처방·복약 지도 확인',
      request: clinicReq,
      fields: ['meds', 'newMed'],
    }
    const hop1 = await postJson(`${guardian}/api/relay/hop`, hopPayload)
    assert.equal(hop1.status, 200)
    assert.equal(hop1.json.consentScope, 'session')
    assert.equal(hop1.json.network, 'care_clinic')
    assert.match(hop1.json.reply, /처방의 확인 결과/)
    assert.match(hop1.json.reply, /합성 데모 응답/)

    // Second call to the SAME origin in this session needs no new consent
    const hop2 = await postJson(`${guardian}/api/relay/hop`, hopPayload)
    assert.equal(hop2.status, 200)
    assert.equal(hop2.json.consentScope, 'session')

    // A different origin is a new destination -> consent required
    const otherOrigin = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, { sessionId }))
    assert.equal(otherOrigin.status, 403)
    assert.equal(otherOrigin.json.error, 'consent_required')

    // Allow the pharmacy for this session too -> pickup & interaction both work
    const decidePharm = await postJson(`${guardian}/api/consent/decide`, {
      sessionId,
      origin: relay.origins.pharmacy,
      decision: 'allow-session',
      purpose: '다음 조제·수령 시간 확인',
      request: '다음 조제 날짜와 약국에서 받을 수 있는 시간을 알려 주세요.',
      label: '햇살약국 · Care Pharmacy',
    })
    assert.equal(decidePharm.json.scope, 'session')
    const pickupHop = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId,
      purpose: '다음 조제·수령 시간 확인',
      request: '다음 조제 날짜와 약국에서 받을 수 있는 시간을 알려 주세요.',
      fields: ['meds'],
    }))
    assert.equal(pickupHop.status, 200)
    assert.deepEqual(pickupHop.json.actionsCalled, ['list_pickup_slots'])
    assert.match(pickupHop.json.reply, /1월 22일\(금\)/)
    assert.match(pickupHop.json.reply, /목요일 오전 10시/)
    assert.equal(pickupHop.json.facts.slots.length, 3)
    assert.deepEqual(pickupHop.json.fields, ['meds'])

    const sess = await getJson(`${guardian}/api/session?sessionId=${sessionId}`)
    assert.equal(sess.json.session.consents.length, 2)
    assert.deepEqual(
      sess.json.session.consents.map((c) => c.origin).sort(),
      [relay.origins.clinic, relay.origins.pharmacy].sort(),
    )

    // Reset session -> consents gone
    const reset = await postJson(`${guardian}/api/session/reset`, { sessionId })
    assert.equal(reset.json.ok, true)
    const afterReset = await postJson(`${guardian}/api/relay/hop`, hopPayload)
    assert.equal(afterReset.status, 403)
    assert.equal(afterReset.json.error, 'consent_required')
  })
})

test('same-origin writes require browser confirmation, block cross-origin, save state, and CC log note_writer drafts', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins

    // Without confirmation -> 409
    const unconfirmed = await postJson(`${guardian}/api/site-actions/confirm_pickup_time`, { slotId: 'thu-10' })
    assert.equal(unconfirmed.status, 409)
    assert.equal(unconfirmed.json.error, 'confirmation_required')

    // From another origin -> 403
    const crossOrigin = await postJson(
      `${guardian}/api/site-actions/confirm_pickup_time`,
      { slotId: 'thu-10', confirmed: true },
      { origin: relay.origins.pharmacy },
    )
    assert.equal(crossOrigin.status, 403)
    assert.equal(crossOrigin.json.error, 'cross_origin_write_forbidden')

    // Unknown slot -> 400
    const badSlot = await postJson(
      `${guardian}/api/site-actions/confirm_pickup_time`,
      { slotId: 'sun-99', confirmed: true },
      { origin: guardian },
    )
    assert.equal(badSlot.status, 400)
    assert.equal(badSlot.json.error, 'unknown_slot')

    // Confirmed same-origin write -> saved
    const saved = await postJson(
      `${guardian}/api/site-actions/confirm_pickup_time`,
      { slotId: 'thu-10', confirmed: true, sessionId: 's-write' },
      { origin: guardian },
    )
    assert.equal(saved.status, 200)
    assert.equal(saved.json.ok, true)
    assert.equal(saved.json.pickup.label, '목요일 오전 10시')

    const care = await getJson(`${guardian}/api/care-state`)
    assert.equal(care.json.careState.pickupConfirmed.slotId, 'thu-10')

    // note_writer draft (read-like) then confirmed save
    const note = await postJson(`${guardian}/api/note`, {
      parentLabel: '어머니',
      dateLabel: care.json.careState.schedule.nextRefillLabel,
      slotLabel: care.json.careState.pickupConfirmed.label,
      pharmacyName: '햇살약국',
    })
    assert.equal(note.status, 200)
    assert.match(note.json.text, /목요일 오전 10시에 햇살약국에서 약 받으실 수 있어요/)
    assert.ok(note.json.sentences <= 2)

    const noteUnconfirmed = await postJson(`${guardian}/api/site-actions/save_guardian_note`, { text: note.json.text })
    assert.equal(noteUnconfirmed.status, 409)

    const noteSaved = await postJson(
      `${guardian}/api/site-actions/save_guardian_note`,
      { text: note.json.text, confirmed: true, sessionId: 's-write' },
      { origin: guardian },
    )
    assert.equal(noteSaved.status, 200)
    const care2 = await getJson(`${guardian}/api/care-state`)
    assert.equal(care2.json.careState.guardianNotes.length, 1)
    assert.equal(care2.json.careState.guardianNotes[0].text, note.json.text)

    const badNote = await postJson(
      `${guardian}/api/site-actions/save_guardian_note`,
      { text: '주민등록번호도 같이 보낼게요', confirmed: true },
      { origin: guardian },
    )
    assert.equal(badNote.status, 400)
    assert.equal(badNote.json.error, 'private_info_in_request')
  })
})

test('audit log records consent, hop, deny, blocked and write events in a valid hash chain', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins
    const sessionId = 's-audit'

    // deny (audited) then allow-session (audited) + hop (audited) + write (audited)
    await postJson(`${guardian}/api/consent/decide`, {
      sessionId,
      origin: relay.origins.clinic,
      decision: 'deny',
      purpose: '처방 확인',
      request: '처방 확인 부탁드려요',
    })
    await postJson(`${guardian}/api/consent/decide`, {
      sessionId,
      origin: relay.origins.pharmacy,
      decision: 'allow-session',
      purpose: '복약 상호작용 확인',
      request: pharmacyHop(relay).request,
    })
    await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, { sessionId }))
    await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, {
      sessionId,
      origin: relay.origins.clinic,
      networkUrl: `${relay.origins.clinic}/care_clinic`,
    }))
    await postJson(
      `${guardian}/api/site-actions/confirm_pickup_time`,
      { slotId: 'fri-15', confirmed: true, sessionId },
      { origin: guardian },
    )

    const audit = await getJson(`${guardian}/api/audit?sessionId=${sessionId}`)
    assert.equal(audit.json.ok, true)
    assert.equal(audit.json.chainValid, true)
    const types = audit.json.entries.map((e) => `${e.type}:${e.outcome}`)
    assert.ok(types.includes('consent:denied'))
    assert.ok(types.includes('consent:allowed'))
    assert.ok(types.includes('hop:ok'))
    assert.ok(types.includes('hop:blocked')) // clinic hop without consent
    assert.ok(types.includes('write:ok'))

    // chain fields on every entry
    let prev = 'GENESIS'
    for (const e of audit.json.entries) {
      assert.equal(e.prevHash, prev)
      assert.match(e.hash, /^[0-9a-f]{64}$/)
      assert.ok(e.seq >= 1)
      prev = e.hash
    }
    // No caller private context appears in the audit log
    const text = JSON.stringify(audit.json.entries)
    assert.ok(!text.includes('돌봄길'))
    assert.ok(!text.includes('주민등록'))
  })
})

test('fails closed with a clear error when a peer site is down', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins
    const sessionId = 's-down'

    await postJson(`${guardian}/api/consent/decide`, {
      sessionId,
      origin: relay.origins.pharmacy,
      decision: 'allow-session',
      purpose: '복약 상호작용 확인',
      request: pharmacyHop(relay).request,
    })

    // Take the pharmacy site offline
    await new Promise((resolve) => relay.servers.pharmacy.close(resolve))

    const hop = await postJson(`${guardian}/api/relay/hop`, pharmacyHop(relay, { sessionId }))
    assert.equal(hop.status, 502)
    assert.equal(hop.json.ok, false)
    assert.equal(hop.json.error, 'peer_unavailable')
    assert.match(hop.json.message, /추측하지 않았어요/)

    const audit = await getJson(`${guardian}/api/audit?sessionId=${sessionId}`)
    assert.equal(audit.json.chainValid, true)
    const errEntry = audit.json.entries.find((e) => e.type === 'hop' && e.outcome === 'error')
    assert.ok(errEntry)
    assert.equal(errEntry.error, 'peer_unavailable')
  })
})
