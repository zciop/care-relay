import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { startRelayServers } from '../server/index.mjs'

async function withDataDir(fn) {
  const dataDir = mkdtempSync(join(tmpdir(), 'care-relay-cfg-'))
  try {
    await fn(dataDir)
  } finally {
    rmSync(dataDir, { recursive: true, force: true })
  }
}

async function getJson(url) {
  const res = await fetch(url)
  return { status: res.status, headers: res.headers, json: await res.json().catch(() => null) }
}

test('PUBLIC_*_ORIGIN rewrite allowed_peers, links.json and the guardian network text (local http default stays)', async () => {
  await withDataDir(async (dataDir) => {
    const env = {
      PUBLIC_GUARDIAN_ORIGIN: 'https://care-relay.duckdns.org',
      PUBLIC_PHARMACY_ORIGIN: 'https://care-relay-pharmacy.duckdns.org',
      PUBLIC_CLINIC_ORIGIN: 'https://care-relay-clinic.duckdns.org',
      PEER_TIMEOUT_MS: '9000',
    }
    const relay = await startRelayServers({ env, ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir })
    try {
      assert.deepEqual(relay.origins, {
        guardian: 'https://care-relay.duckdns.org',
        pharmacy: 'https://care-relay-pharmacy.duckdns.org',
        clinic: 'https://care-relay-clinic.duckdns.org',
      })
      const local = `http://127.0.0.1:${relay.ports.guardian}`
      const manifest = await getJson(`${local}/agent-manifest.json`)
      assert.deepEqual(manifest.json.allowed_peers, [
        'https://care-relay-pharmacy.duckdns.org',
        'https://care-relay-clinic.duckdns.org',
      ])
      const links = await getJson(`${local}/links.json`)
      assert.equal(links.json.networks.care_relay.pharmacy, 'https://care-relay-pharmacy.duckdns.org/care_pharmacy')
      assert.equal(links.json.networks.care_relay.clinic, 'https://care-relay-clinic.duckdns.org/care_clinic')
      const net = await (await fetch(`${local}/care_relay.network.json`)).text()
      assert.ok(net.includes('https://care-relay-pharmacy.duckdns.org/care_pharmacy'))
      assert.ok(!net.includes('sunshine-pharmacy.example'))
      const health = await getJson(`${local}/api/health`)
      assert.equal(health.json.origins.guardian, 'https://care-relay.duckdns.org')
    } finally {
      await relay.close()
    }
  })
})

test('SITE_ROLE starts ONLY the chosen site and PORT is used for that instance', async () => {
  await withDataDir(async (dataDir) => {
    const env = {
      SITE_ROLE: 'pharmacy',
      PORT: '0',
      PUBLIC_GUARDIAN_ORIGIN: 'https://care-relay.duckdns.org',
      PUBLIC_PHARMACY_ORIGIN: 'https://care-relay-pharmacy.duckdns.org',
      PUBLIC_CLINIC_ORIGIN: 'https://care-relay-clinic.duckdns.org',
    }
    const relay = await startRelayServers({ env, dataDir })
    try {
      assert.equal(relay.role, 'pharmacy')
      assert.equal(relay.servers.pharmacy.listening, true)
      assert.equal(relay.servers.guardian.listening, false)
      assert.equal(relay.servers.clinic.listening, false)
      assert.equal(relay.origins.pharmacy, 'https://care-relay-pharmacy.duckdns.org')
      // The one started server answers on the PaaS PORT (port 0 → ephemeral).
      const local = `http://127.0.0.1:${relay.ports.pharmacy}`
      const manifest = await getJson(`${local}/agent-manifest.json`)
      assert.equal(manifest.status, 200)
      assert.equal(manifest.json.networks[0].name, 'care_pharmacy')
      assert.equal(manifest.headers.get('access-control-allow-origin'), '*')
      const net = await getJson(`${local}/care_pharmacy.network.json`)
      assert.equal(net.status, 200)
    } finally {
      await relay.close()
    }
  })
})

test('SITE_ROLE=guardian starts only the guardian origin; unknown SITE_ROLE fails fast', async () => {
  await withDataDir(async (dataDir) => {
    const relay = await startRelayServers({
      env: { SITE_ROLE: 'guardian', PORT: '0', PUBLIC_PHARMACY_ORIGIN: 'https://p.example', PUBLIC_CLINIC_ORIGIN: 'https://c.example' },
      dataDir,
    })
    try {
      assert.equal(relay.servers.guardian.listening, true)
      assert.equal(relay.servers.pharmacy.listening, false)
      assert.equal(relay.servers.clinic.listening, false)
      const local = `http://127.0.0.1:${relay.ports.guardian}`
      const manifest = await getJson(`${local}/agent-manifest.json`)
      assert.deepEqual(manifest.json.allowed_peers, ['https://p.example', 'https://c.example'])
      assert.equal((await fetch(`${local}/runtime/care-runtime.js`)).status, 200)
    } finally {
      await relay.close()
    }
    await assert.rejects(
      () => startRelayServers({ env: { SITE_ROLE: 'nope' }, ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir }),
      /unknown SITE_ROLE/,
    )
  })
})

test('local default (no env) still serves all three origins on 127.0.0.1 http', async () => {
  await withDataDir(async (dataDir) => {
    const relay = await startRelayServers({ env: {}, ports: { guardian: 0, pharmacy: 0, clinic: 0 }, dataDir })
    try {
      assert.equal(relay.role, null)
      assert.match(relay.origins.guardian, /^http:\/\/127\.0\.0\.1:\d+$/)
      assert.match(relay.origins.pharmacy, /^http:\/\/127\.0\.0\.1:\d+$/)
      assert.match(relay.origins.clinic, /^http:\/\/127\.0\.0\.1:\d+$/)
      assert.notEqual(relay.origins.guardian, relay.origins.pharmacy)
      assert.equal(relay.servers.guardian.listening && relay.servers.pharmacy.listening && relay.servers.clinic.listening, true)
    } finally {
      await relay.close()
    }
  })
})
