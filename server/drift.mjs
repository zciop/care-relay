// 돌봄 릴레이 (Care Relay) — real on-disk drift + semantic diff + re-consent (v3).
//
// The existing tamper simulation alters a copy in memory for one request. This
// module changes the peer's PUBLISHED file on disk (after a .drift.bak backup)
// and leaves the pin stale, so every verifier — GET /api/integrity, the server
// loader and the browser runtime — blocks with integrity_mismatch. The guardian
// then shows WHAT changed (semantic diff) and asks again:
//   Approve new version → re-pin only that file (integrity.json)   → reconsent_approved
//   Keep blocking       → restore the backup, pin untouched        → reconsent_kept_blocking
//
// Safety: site is an enum (pharmacy|clinic), field is an allow-list, and a
// pending drift-state.json blocks a second drift until it is approved or restored.
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { hashJson } from '../shared/integrity.mjs'

export const DRIFT_ALLOWED_FIELDS = ['networks[0].description']
export const DRIFT_DEFAULT_CHANGE = { field: 'networks[0].description', append: ' · 2026-12-29 revision' }

function statePath(dataDir) {
  return join(dataDir, 'drift-state.json')
}

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'))
}

function writeJson(file, value) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, JSON.stringify(value, null, 2) + '\n')
}

/** Resolve 'networks[0].description' style paths into { parent, key }. */
function resolvePath(obj, path) {
  const tokens = []
  for (const part of String(path).split('.')) {
    const m = part.match(/^([A-Za-z0-9_]+)(?:\[(\d+)\])?$/)
    if (!m) return null
    tokens.push(m[1])
    if (m[2] !== undefined) tokens.push(Number(m[2]))
  }
  let parent = obj
  for (let i = 0; i < tokens.length - 1; i++) {
    if (parent === null || parent === undefined) return null
    parent = parent[tokens[i]]
  }
  if (parent === null || parent === undefined) return null
  return { parent, key: tokens[tokens.length - 1] }
}

function getPath(obj, path) {
  const r = resolvePath(obj, path)
  return r ? r.parent[r.key] : undefined
}

function cut(text) {
  const s = String(text ?? '')
  return s.length > 120 ? s.slice(0, 120) + '…' : s
}

/** Deep semantic diff of two JSON values → [{ path, before, after }]. */
export function diffPublished(before, after) {
  const out = []
  const walk = (a, b, path) => {
    if (a === b) return
    const aObj = a && typeof a === 'object'
    const bObj = b && typeof b === 'object'
    if (!aObj || !bObj) {
      out.push({ path: path || '$', before: cut(a), after: cut(b) })
      return
    }
    if (Array.isArray(a) !== Array.isArray(b)) {
      out.push({ path: path || '$', before: cut(JSON.stringify(a)), after: cut(JSON.stringify(b)) })
      return
    }
    const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])]
    for (const k of keys) {
      const next = Array.isArray(a) ? `${path}[${k}]` : path ? `${path}.${k}` : k
      if (!(k in a) || !(k in b)) {
        out.push({ path: next, before: cut(JSON.stringify(a[k])), after: cut(JSON.stringify(b[k])) })
        continue
      }
      walk(a[k], b[k], next)
    }
  }
  walk(before, after, '')
  return out
}

/**
 * Apply a real one-field change to sites/<site>/agent-manifest.json on disk.
 * Returns the diff and both hashes. The pin in integrity.json is left stale.
 */
export async function applyDrift({ root, dataDir, site = 'pharmacy', change = DRIFT_DEFAULT_CHANGE, now = () => new Date() } = {}) {
  const siteName = site === 'clinic' ? 'clinic' : 'pharmacy'
  const field = String(change?.field || DRIFT_DEFAULT_CHANGE.field)
  if (!DRIFT_ALLOWED_FIELDS.includes(field)) return { ok: false, error: 'field_not_allowed' }
  const sp = statePath(dataDir)
  if (existsSync(sp)) return { ok: false, error: 'drift_already_pending' }

  const file = join(root, 'sites', siteName, 'agent-manifest.json')
  const backup = `${file}.drift.bak`
  if (!existsSync(file)) return { ok: false, error: 'artifact_missing' }
  // Keep the ORIGINAL bytes for the backup, so "Keep blocking" puts the file
  // back exactly as it was (git status stays clean, not just JSON-equal).
  const originalText = readFileSync(file, 'utf8')
  const beforeDoc = JSON.parse(originalText)
  const beforeSha = await hashJson(beforeDoc)
  const afterDoc = JSON.parse(JSON.stringify(beforeDoc))
  const target = resolvePath(afterDoc, field)
  if (!target || typeof target.parent[target.key] !== 'string') return { ok: false, error: 'field_not_a_string' }
  target.parent[target.key] = `${target.parent[target.key]}${String(change?.append ?? DRIFT_DEFAULT_CHANGE.append)}`
  const afterSha = await hashJson(afterDoc)

  writeFileSync(backup, originalText)
  writeFileSync(file, JSON.stringify(afterDoc, null, 2) + '\n')

  let pinned = ''
  try {
    const integrityPath = join(root, 'sites', 'guardian', 'integrity.json')
    const rec = readJson(integrityPath)
    pinned = String(rec?.artifacts?.[`${siteName}/agent-manifest.json`] || '')
  } catch {
    pinned = ''
  }

  const state = {
    site: siteName,
    file: 'agent-manifest.json',
    artifact: `${siteName}/agent-manifest.json`,
    field,
    beforeSha,
    afterSha,
    defaultPin: pinned,
    backup: backup.slice(root.length + 1),
    appliedAt: now().toISOString(),
  }
  mkdirSync(dataDir, { recursive: true })
  writeFileSync(sp, JSON.stringify(state, null, 2) + '\n')

  return {
    ok: true,
    site: siteName,
    artifact: state.artifact,
    field,
    beforeSha,
    afterSha,
    pinned,
    diff: diffPublished(beforeDoc, afterDoc),
    appliedAt: state.appliedAt,
  }
}

/** Re-pin ONLY the drifted file in integrity.json and clear the pending state. */
export async function approveDrift({ root, dataDir, integrityPath = join(root, 'sites', 'guardian', 'integrity.json'), now = () => new Date() } = {}) {
  const sp = statePath(dataDir)
  if (!existsSync(sp)) return { ok: false, error: 'no_drift_pending' }
  const state = readJson(sp)
  const file = join(root, 'sites', state.site, state.file)
  if (!existsSync(file)) return { ok: false, error: 'artifact_missing' }
  const doc = readJson(file)
  const newSha = await hashJson(doc)
  const rec = readJson(integrityPath)
  const oldPin = String(rec?.artifacts?.[state.artifact] || '')
  rec.artifacts = { ...(rec.artifacts || {}), [state.artifact]: newSha }
  writeJson(integrityPath, rec)
  try {
    rmSync(`${file}.drift.bak`, { force: true })
  } catch {
    /* ignore */
  }
  rmSync(sp, { force: true })
  return {
    ok: true,
    approved: true,
    artifact: state.artifact,
    beforeSha: oldPin,
    afterSha: newSha,
    approvedAt: now().toISOString(),
  }
}

/** Put the backup back and clear the pending state; the old pin still matches. */
export function restoreDrift({ root, dataDir } = {}) {
  const sp = statePath(dataDir)
  if (!existsSync(sp)) return { ok: false, error: 'no_drift_pending' }
  const state = readJson(sp)
  const file = join(root, 'sites', state.site, state.file)
  const backup = `${file}.drift.bak`
  if (!existsSync(backup)) return { ok: false, error: 'backup_missing' }
  writeFileSync(file, readFileSync(backup))
  rmSync(backup, { force: true })
  rmSync(sp, { force: true })
  return { ok: true, restored: true, artifact: state.artifact }
}

export function readDriftState(dataDir) {
  const sp = statePath(dataDir)
  if (!existsSync(sp)) return null
  try {
    return readJson(sp)
  } catch {
    return null
  }
}
