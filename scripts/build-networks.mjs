// Validate the three published agentic sites, write each site's
// .well-known/agentic-web.json discovery summary, and pin the SHA-256 of every
// agent-manifest.json / *.network.json in sites/guardian/integrity.json.
//   npm run build:networks
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ACTION_ENDPOINTS } from '../shared/agents.mjs'
import { INTEGRITY_ARTIFACTS, createIntegrityRecord, hashJson } from '../shared/integrity.mjs'
import { validateAgentManifest, validateNetworkDefinition } from '../shared/policy.mjs'
import { syncRuntimeLib } from './sync-runtime.mjs'

// Keep sites/guardian/runtime/lib in sync with shared/*.mjs before anything is pinned.
const synced = syncRuntimeLib()
if (synced.length) console.log(`✓ runtime/lib synced: ${synced.join(', ')}`)

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SITES = ['guardian', 'pharmacy', 'clinic']
const KNOWN_TOOLBOXES = new Set([
  ...Object.keys(ACTION_ENDPOINTS),
  'website_get_care_state',
  'website_confirm_pickup_time',
  'website_save_guardian_note',
])

let allOk = true
const results = []

for (const site of SITES) {
  const dir = join(root, 'sites', site)
  const errors = []
  let manifest
  try {
    manifest = JSON.parse(readFileSync(join(dir, 'agent-manifest.json'), 'utf8'))
  } catch (err) {
    console.error(`✗ ${site}: cannot read agent-manifest.json — ${err.message}`)
    allOk = false
    continue
  }

  const vm = validateAgentManifest(manifest)
  if (!vm.ok) errors.push(...vm.errors)

  const sha256 = { 'agent-manifest.json': await hashJson(manifest) }
  for (const net of manifest.networks || []) {
    const hoconPath = resolve(dir, net.hocon)
    if (!hoconPath.startsWith(resolve(dir))) {
      errors.push(`network_path_escape:${net.name}`)
      continue
    }
    if (!existsSync(hoconPath)) {
      errors.push(`missing_network_file:${net.hocon}`)
      continue
    }
    let doc
    try {
      doc = JSON.parse(readFileSync(hoconPath, 'utf8'))
    } catch (err) {
      errors.push(`invalid_network_json:${net.name}`)
      continue
    }
    sha256[basename(net.hocon)] = await hashJson(doc)
    const vn = validateNetworkDefinition(doc, net.front_man || net.name)
    if (!vn.ok) errors.push(...vn.errors.map((e) => `${net.name}:${e}`))
    for (const t of doc.tools || []) {
      if (t.toolbox && !KNOWN_TOOLBOXES.has(t.toolbox)) errors.push(`${net.name}:unknown_toolbox:${t.toolbox}`)
    }
  }

  if (!existsSync(join(dir, 'links.json'))) errors.push('missing_links_json')
  if (manifest.actions?.module && !existsSync(resolve(dir, manifest.actions.module))) errors.push('missing_site_actions_module')
  if (manifest.actions?.bridge && !existsSync(resolve(dir, manifest.actions.bridge))) errors.push('missing_action_bridge')

  if (errors.length) {
    allOk = false
    console.error(`✗ ${site}:`, errors)
    continue
  }

  const wkDir = join(dir, '.well-known')
  mkdirSync(wkDir, { recursive: true })
  const summary = {
    site,
    spec: 'open-agentic-web-mvp-0.3',
    brand: manifest.brand,
    networks: manifest.networks.map((n) => ({ name: n.name, front_man: n.front_man, hocon: n.hocon })),
    allowed_peers: manifest.allowed_peers,
    peer_policy: manifest.peer_policy,
    sly_data: manifest.sly_data ?? { default: 'deny' },
    actions: manifest.actions?.agentTools || [],
    integrity: {
      algorithm: 'sha256',
      canonicalization: 'sorted-keys-json-v1',
      pinned_in: 'sites/guardian/integrity.json',
      sha256,
    },
    generated_by: 'scripts/build-networks.mjs',
  }
  writeFileSync(join(wkDir, 'agentic-web.json'), JSON.stringify(summary, null, 2) + '\n')
  console.log(`✓ ${site}: ${manifest.networks.map((n) => n.name).join(', ')}`)
  results.push(summary)
}

if (!allOk) {
  console.error('network validation failed')
  process.exit(1)
}

// Pin every published manifest and network definition for fail-closed integrity checks.
const provided = {}
for (const artifact of INTEGRITY_ARTIFACTS) {
  provided[artifact.key] = JSON.parse(readFileSync(join(root, 'sites', artifact.site, artifact.file), 'utf8'))
}
const integrityRecord = await createIntegrityRecord(provided)
writeFileSync(join(root, 'sites', 'guardian', 'integrity.json'), JSON.stringify(integrityRecord, null, 2) + '\n')
console.log(`✓ integrity: pinned ${INTEGRITY_ARTIFACTS.length} artifacts → sites/guardian/integrity.json`)
console.log(`validated ${results.length} sites and wrote .well-known/agentic-web.json`)
