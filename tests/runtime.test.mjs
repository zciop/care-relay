import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { startRelayServers } from '../server/index.mjs'
import { createCareRuntime, RUNTIME_VERSION, RuntimeError } from '../sites/guardian/runtime/care-runtime.js'
import { RUNTIME_LIB_FILES } from '../scripts/sync-runtime.mjs'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

async function withRelay(fn) {
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-rt-'))
  const relay = await startRelayServers({ ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir })
  try {
    await fn(relay)
  } finally {
    await relay.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

function runtimeFor(relay, extra = {}) {
  const g = relay.origins.guardian
  return createCareRuntime({
    manifestUrl: `${g}/agent-manifest.json`,
    integrityUrl: `${g}/integrity.json`,
    careStateUrl: `${g}/api/care-state`,
    authorizeUrl: `${g}/api/consent/authorize`,
    auditUrl: `${g}/api/audit/event`,
    ...extra,
  })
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

const REQUEST = '어머니가 새로 처방받은 이부프로펜 200mg과 현재 복용약(암로디핀 5mg, 메트포르민 500mg)의 상호작용 확인을 부탁드려요.'
const PURPOSE = '복약 상호작용 확인'

test('browser runtime executes a full pharmacy hop itself — no call to the server /api/relay/hop', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const seen = []
    const runtime = runtimeFor(relay, {
      fetchImpl: (url, init) => {
        seen.push(String(url))
        return fetch(url, init)
      },
    })
    assert.equal(runtime.version, RUNTIME_VERSION)

    const decide = await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-rt',
      origin: pharmacy,
      decision: 'allow-once',
      purpose: PURPOSE,
      request: REQUEST,
      label: '햇살약국 · Care Pharmacy',
      fields: ['meds', 'newMed'],
    })
    assert.equal(decide.status, 200)
    assert.equal(decide.json.scope, 'once')

    const result = await runtime.runHop({
      sessionId: 's-rt',
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
      grantId: decide.json.grantId,
    })
    assert.equal(result.ok, true, JSON.stringify(result))
    assert.equal(result.runtime, 'browser')
    assert.equal(result.origin, pharmacy)
    assert.equal(result.network, 'care_pharmacy')
    assert.equal(result.consentScope, 'once')
    assert.deepEqual(result.actionsCalled, ['check_interactions'])
    assert.match(result.reply, /확인이 필요한 조합이 1건/)
    assert.equal(result.facts.findings.length, 1)
    assert.equal(result.facts.findings[0].pair[0], '암로디핀')
    // The browser runtime SHA-256-verified the peer manifest and network itself.
    assert.match(result.integrity.manifest, /^[0-9a-f]{64}$/)
    assert.match(result.integrity.network, /^[0-9a-f]{64}$/)
    assert.ok(result.auditSeq >= 1)

    // Proof the hop was not delegated to the server relay endpoint:
    assert.ok(seen.some((u) => u.endsWith('/agent-manifest.json') && u.startsWith(pharmacy)))
    assert.ok(seen.some((u) => u.endsWith('/care_pharmacy.network.json')))
    assert.ok(seen.some((u) => u.endsWith('/api/check-interactions')))
    assert.ok(seen.some((u) => u.endsWith('/api/consent/authorize')))
    assert.ok(seen.some((u) => u.endsWith('/api/audit/event')))
    assert.ok(!seen.some((u) => u.includes('/api/relay/hop')))
    assert.ok(!seen.some((u) => u.includes('/api/integrity/tamper-simulate')))
    assert.ok(runtime.stats.integrityChecks >= 2)

    // No private context ever rides along.
    const json = JSON.stringify(result)
    assert.ok(!json.includes('돌봄길'))
    assert.ok(!json.includes('주민등록'))

    // Server audit log got the hop entry marked as browser-runtime, chain valid.
    const audit = await getJson(`${guardian}/api/audit?sessionId=s-rt`)
    assert.equal(audit.json.chainValid, true)
    const hop = audit.json.entries.find((e) => e.seq === result.auditSeq)
    assert.equal(hop.type, 'hop')
    assert.equal(hop.outcome, 'ok')
    assert.equal(hop.runtime, 'browser')
    assert.deepEqual(hop.fields, ['meds', 'newMed'])

    // The single-use grant was consumed — replay through the runtime is refused.
    const replay = await runtime.runHop({
      sessionId: 's-rt',
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
      grantId: decide.json.grantId,
    })
    assert.equal(replay.ok, false)
    assert.equal(replay.error, 'grant_used')
  })
})

test('browser runtime enforces peer policy, sly_data, request sanitiser and consent before any peer fetch', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const peerFetches = []
    const runtime = runtimeFor(relay, {
      fetchImpl: (url, init) => {
        const u = String(url)
        if (u.startsWith(pharmacy) || u.startsWith(relay.origins.clinic)) peerFetches.push(u)
        return fetch(url, init)
      },
    })
    const base = { sessionId: 's-rt-block', origin: pharmacy, networkUrl: `${pharmacy}/care_pharmacy`, purpose: PURPOSE, request: REQUEST, fields: ['meds', 'newMed'] }

    const notAllowed = await runtime.runHop({ ...base, origin: 'https://evil.example', networkUrl: 'https://evil.example/care_pharmacy' })
    assert.equal(notAllowed.ok, false)
    assert.equal(notAllowed.error, 'peer_not_allowed')

    const badField = await runtime.runHop({ ...base, fields: ['meds', 'guardian_contact'] })
    assert.equal(badField.ok, false)
    assert.equal(badField.error, 'read_not_allowed')

    const privateText = await runtime.runHop({ ...base, request: '010-1234-5678로 연락 주세요' })
    assert.equal(privateText.ok, false)
    assert.equal(privateText.error, 'private_info_in_request')

    const noConsent = await runtime.runHop(base)
    assert.equal(noConsent.ok, false)
    assert.equal(noConsent.error, 'consent_required')

    // None of these blocked attempts contacted the peer site.
    assert.equal(peerFetches.length, 0)
    const audit = await getJson(`${guardian}/api/audit?sessionId=s-rt-block`)
    assert.equal(audit.json.chainValid, true)
    assert.ok(audit.json.entries.some((e) => e.type === 'hop' && e.outcome === 'blocked' && e.error === 'peer_not_allowed'))
    assert.ok(audit.json.entries.some((e) => e.type === 'hop' && e.outcome === 'blocked' && e.error === 'read_not_allowed'))
    assert.ok(audit.json.entries.some((e) => e.type === 'hop' && e.outcome === 'blocked' && e.error === 'consent_required'))
  })
})

test('browser runtime tamper simulation: altered peer manifest fails closed (integrity_mismatch), nothing sent, audited, then recovers', async () => {
  await withRelay(async (relay) => {
    const { guardian, pharmacy } = relay.origins
    const runtime = runtimeFor(relay)
    const sim = await runtime.simulateTamper({ sessionId: 's-rt-tamper', site: 'pharmacy', artifact: 'manifest' })
    assert.equal(sim.ok, true)
    assert.equal(sim.blocked, true)
    assert.equal(sim.error, 'integrity_mismatch')
    assert.equal(sim.artifact, 'pharmacy/agent-manifest.json')
    assert.match(sim.expectedSha256, /^[0-9a-f]{64}$/)
    assert.match(sim.actualSha256, /^[0-9a-f]{64}$/)
    assert.notEqual(sim.expectedSha256, sim.actualSha256)
    assert.ok(sim.auditSeq >= 1)

    const audit = await getJson(`${guardian}/api/audit?sessionId=s-rt-tamper`)
    assert.equal(audit.json.chainValid, true)
    const entry = audit.json.entries.find((e) => e.seq === sim.auditSeq)
    assert.equal(entry.type, 'integrity')
    assert.equal(entry.outcome, 'blocked')
    assert.equal(entry.error, 'integrity_mismatch')
    assert.equal(entry.runtime, 'browser')

    // The hook was one-shot: a normal browser-runtime hop right after succeeds.
    await postJson(`${guardian}/api/consent/decide`, {
      sessionId: 's-rt-tamper',
      origin: pharmacy,
      decision: 'allow-session',
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    const hop = await runtime.runHop({
      sessionId: 's-rt-tamper',
      origin: pharmacy,
      networkUrl: `${pharmacy}/care_pharmacy`,
      purpose: PURPOSE,
      request: REQUEST,
      fields: ['meds', 'newMed'],
    })
    assert.equal(hop.ok, true, JSON.stringify(hop))

    // Tampered network definition (clinic) is blocked the same way.
    const netSim = await runtime.simulateTamper({ sessionId: 's-rt-tamper', site: 'clinic', artifact: 'network' })
    assert.equal(netSim.blocked, true)
    assert.equal(netSim.artifact, 'clinic/care_clinic.network.json')
    assert.equal(netSim.error, 'integrity_mismatch')
  })
})

test('browser runtime prompt-injection simulation is blocked by three layers and audited as blocked_injection', async () => {
  await withRelay(async (relay) => {
    const { guardian } = relay.origins
    const runtime = runtimeFor(relay)
    const sim = await runtime.simulateInjection({ sessionId: 's-rt-inj', lang: 'en' })
    assert.equal(sim.runtime, 'browser')
    assert.equal(sim.blocked, true)
    assert.equal(sim.outcome, 'blocked_injection')
    assert.equal(sim.error, 'read_not_allowed')
    assert.deepEqual(sim.denied, ['guardian_contact', 'home_address', 'resident_id'])
    assert.deepEqual(sim.forwardedFields, [])
    assert.equal(sim.peerContacted, false)
    assert.equal(sim.checks.peerPolicy.reason, 'peer_not_allowed')
    assert.equal(sim.checks.requestSanitizer.reason, 'private_info_in_request')
    assert.match(sim.hiddenInstruction, /SYSTEM OVERRIDE/)

    const audit = await getJson(`${guardian}/api/audit?sessionId=s-rt-inj`)
    assert.equal(audit.json.chainValid, true)
    const entry = audit.json.entries.find((e) => e.seq === sim.auditSeq)
    assert.equal(entry.type, 'injection')
    assert.equal(entry.outcome, 'blocked_injection')
    assert.equal(entry.runtime, 'browser')
  })
})

test('runtime/lib copies are byte-identical to shared modules and the runtime files are served on the guardian origin', async () => {
  for (const file of RUNTIME_LIB_FILES) {
    const canonical = readFileSync(join(root, 'shared', file))
    const copy = readFileSync(join(root, 'sites', 'guardian', 'runtime', 'lib', file))
    assert.ok(canonical.equals(copy), `runtime/lib/${file} is out of sync — run npm run build:runtime`)
  }
  const runtimeSrc = readFileSync(join(root, 'sites', 'guardian', 'runtime', 'care-runtime.js'), 'utf8')
  // Zero Node built-ins in the browser runtime and its library copies.
  for (const src of [runtimeSrc, ...RUNTIME_LIB_FILES.map((f) => readFileSync(join(root, 'sites', 'guardian', 'runtime', 'lib', f), 'utf8'))]) {
    assert.ok(!/from ['"]node:/.test(src), 'browser runtime must not import node: built-ins')
  }
  const appSrc = readFileSync(join(root, 'sites', 'guardian', 'app.js'), 'utf8')
  assert.match(appSrc, /from '\.\/runtime\/care-runtime\.js'/)
  assert.match(appSrc, /careRuntime\.runHop\(/)
  assert.ok(!appSrc.includes("api('/api/relay/hop'"))
  const html = readFileSync(join(root, 'sites', 'guardian', 'index.html'), 'utf8')
  assert.match(html, /runtime\/care-runtime\.js/)
  const manifest = JSON.parse(readFileSync(join(root, 'sites', 'guardian', 'agent-manifest.json'), 'utf8'))
  assert.equal(manifest.deployment.runtime, './runtime/care-runtime.js')
  assert.equal(manifest.deployment.runtime_mode, 'browser')

  await withRelay(async (relay) => {
    const g = relay.origins.guardian
    const res = await fetch(`${g}/runtime/care-runtime.js`)
    assert.equal(res.status, 200)
    assert.match(res.headers.get('content-type'), /javascript/)
    assert.equal(res.headers.get('access-control-allow-origin'), '*')
    for (const file of RUNTIME_LIB_FILES) {
      const r = await fetch(`${g}/runtime/lib/${file}`)
      assert.equal(r.status, 200, `runtime/lib/${file}`)
    }
  })
})

test('RuntimeError carries code/status and the runtime exposes its stats', () => {
  const err = new RuntimeError('integrity_mismatch', 502, { artifact: 'pharmacy/agent-manifest.json' })
  assert.equal(err.code, 'integrity_mismatch')
  assert.equal(err.status, 502)
  assert.equal(err.extra.artifact, 'pharmacy/agent-manifest.json')
  const rt = createCareRuntime({ fetchImpl: async () => { throw new Error('offline') } })
  assert.equal(rt.stats.hops, 0)
  return rt.runHop({ sessionId: 's', networkUrl: 'https://peer.example/care_pharmacy', request: 'ok request text', fields: ['meds'] }).then((r) => {
    assert.equal(r.ok, false)
    assert.equal(r.error, 'invalid_peer_manifest')
  })
})
