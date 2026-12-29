#!/usr/bin/env node
// oaw-consent-probe — test the door of an Open Agentic Web peer site.
//
//   node scripts/consent-probe.mjs <peer-origin> [/api/check-interactions]
//   node scripts/consent-probe.mjs <peer-origin> /api/check-interactions --receipt ccr1.…
//
// Without --receipt the probe calls the peer action with NO x-care-consent
// header and expects 403 consent_receipt_required (the door is closed).
// With --receipt it attaches the receipt and expects 2xx (the door opened).
//
// MIT · no dependencies · Node 22+
//
//   node scripts/consent-probe.mjs http://127.0.0.1:8084
import { fileURLToPath } from 'node:url'

export async function probeConsent(origin, endpoint = '/api/check-interactions', { receipt = '', body = null, fetchImpl = (...a) => globalThis.fetch(...a) } = {}) {
  const url = `${String(origin).replace(/\/+$/, '')}${endpoint.startsWith('/') ? endpoint : '/' + endpoint}`
  const payload = body ?? (endpoint.includes('pickup') ? {} : { meds: [] })
  let res
  try {
    res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(receipt ? { 'x-care-consent': receipt } : {}) },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000),
    })
  } catch (err) {
    return { ok: false, expected: receipt ? '2xx' : 403, status: 0, error: 'network_error', detail: String(err?.message || err) }
  }
  const json = await res.json().catch(() => ({}))
  if (receipt) {
    return { ok: res.ok, expected: '2xx', status: res.status, error: res.ok ? '' : json.error || 'not_accepted', json }
  }
  const ok = res.status === 403 && json.error === 'consent_receipt_required'
  return { ok, expected: '403 consent_receipt_required', status: res.status, error: json.error || '', json }
}

async function main(argv) {
  const args = argv.slice(2)
  const positional = []
  let receipt = ''
  let body = null
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--receipt') receipt = args[++i] || ''
    else if (args[i] === '--body') body = JSON.parse(args[++i] || '{}')
    else if (args[i] === '--help' || args[i] === '-h') {
      console.log('usage: oaw-consent-probe <peer-origin> [endpoint] [--receipt <x-care-consent value>] [--body <json>]')
      return 0
    } else positional.push(args[i])
  }
  const origin = positional[0]
  if (!origin) {
    console.error('usage: oaw-consent-probe <peer-origin> [endpoint] [--receipt <value>] [--body <json>]')
    return 2
  }
  const endpoint = positional[1] || '/api/check-interactions'
  const r = await probeConsent(origin, endpoint, { receipt, body })
  console.log(JSON.stringify({ origin, endpoint, ...r }, null, 2))
  return r.ok ? 0 : 1
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  main(process.argv).then((code) => process.exit(code))
}
