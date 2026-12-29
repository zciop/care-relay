// 돌봄 릴레이 (Care Relay) — shared policy for the Open Agentic Web MVP Profile 0.3:
//
//   - peer policy (allowed_peers + closed peer_policy)
//   - network identity from URL (final path component = network name)
//   - consent registry: per-hop, origin-scoped, allow-once / allow-session / deny,
//     purpose-bound grants, field binding, re-delegation scope attenuation (F1)
//   - rejection reasons as session rules + consent diff helpers (F2 / F3)
//   - private context (sly_data): deny by default, only explicitly named fields
//   - audit log: append-only hash chain (tamper-evident)
//
// Isomorphic ESM with zero Node built-ins: the same module is imported by the
// server, the browser runtime and unit tests. SHA-256 is implemented in pure
// JavaScript (synchronous) so `sha256()` works in the browser too; the async
// WebCrypto hashing for JSON pins lives in shared/integrity.mjs.

// ---------------------------------------------------------------------------
// SHA-256 (hex) — synchronous, dependency-free, browser + Node
// ---------------------------------------------------------------------------
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])

const rotr = (x, n) => (x >>> n) | (x << (32 - n))

export function sha256(text) {
  const input =
    typeof text === 'string'
      ? new TextEncoder().encode(text)
      : text instanceof Uint8Array
        ? text
        : new TextEncoder().encode(String(text))
  const bitLen = input.length * 8
  const paddedLen = ((input.length + 9 + 63) >> 6) << 6
  const buf = new Uint8Array(paddedLen)
  buf.set(input)
  buf[input.length] = 0x80
  const dv = new DataView(buf.buffer)
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000))
  dv.setUint32(paddedLen - 4, bitLen >>> 0)

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ])
  const w = new Uint32Array(64)
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4)
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
    }
    let a = H[0]
    let b = H[1]
    let c = H[2]
    let d = H[3]
    let e = H[4]
    let f = H[5]
    let g = H[6]
    let h = H[7]
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
      const ch = (e & f) ^ (~e & g)
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const t2 = (S0 + maj) >>> 0
      h = g
      g = f
      f = e
      e = (d + t1) >>> 0
      d = c
      c = b
      b = a
      a = (t1 + t2) >>> 0
    }
    H[0] = (H[0] + a) >>> 0
    H[1] = (H[1] + b) >>> 0
    H[2] = (H[2] + c) >>> 0
    H[3] = (H[3] + d) >>> 0
    H[4] = (H[4] + e) >>> 0
    H[5] = (H[5] + f) >>> 0
    H[6] = (H[6] + g) >>> 0
    H[7] = (H[7] + h) >>> 0
  }
  let out = ''
  for (let i = 0; i < 8; i++) out += H[i].toString(16).padStart(8, '0')
  return out
}

export function normalizeOrigin(value) {
  if (!value) return null
  const raw = String(value).trim()
  if (!raw) return null
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`
    return new URL(withScheme).origin
  } catch {
    return null
  }
}

/** The final path component of a peer URL is its network name (MVP Profile 0.3). */
export function resolveNetworkNameFromUrl(url) {
  try {
    const u = url instanceof URL ? url : new URL(url)
    const parts = u.pathname.split('/').filter(Boolean)
    if (parts.length === 0) return null
    const last = decodeURIComponent(parts[parts.length - 1])
    if (!/^[A-Za-z0-9_-]+$/.test(last) || last.includes('.')) return null
    return last
  } catch {
    return null
  }
}

export function validateAgentManifest(manifest) {
  const errors = []
  if (!manifest || typeof manifest !== 'object') return { ok: false, errors: ['not_object'] }
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) errors.push('missing_networks')
  else {
    for (const n of manifest.networks) {
      if (!n || typeof n.name !== 'string') errors.push('network_without_name')
      if (n && typeof n.hocon !== 'string') errors.push(`network_without_hocon:${n?.name}`)
      if (n && typeof n.front_man !== 'string') errors.push(`network_without_front_man:${n?.name}`)
    }
  }
  if (!Array.isArray(manifest.allowed_peers)) errors.push('missing_allowed_peers')
  if (!manifest.peer_policy || typeof manifest.peer_policy !== 'object') errors.push('missing_peer_policy')
  return { ok: errors.length === 0, errors }
}

export function validateNetworkDefinition(doc, expectedName) {
  const errors = []
  if (!doc || typeof doc !== 'object') return { ok: false, errors: ['not_object'] }
  if (!doc.metadata || typeof doc.metadata !== 'object') errors.push('missing_metadata')
  if (!Array.isArray(doc.tools) || doc.tools.length === 0) {
    errors.push('missing_tools')
  } else {
    const names = doc.tools.map((t) => t?.name)
    if (expectedName && !names.includes(expectedName)) errors.push(`front_tool_missing:${expectedName}`)
    for (const t of doc.tools) {
      if (!t || typeof t.name !== 'string') {
        errors.push('tool_without_name')
        continue
      }
      if (!t.toolbox && !t.function) errors.push(`tool_without_definition:${t.name}`)
    }
  }
  return { ok: errors.length === 0, errors }
}

/**
 * Check whether the caller site's manifest allows contacting targetUrl's origin.
 * @returns {{allowed: boolean, reason?: string, origin?: string, networkName?: string}}
 */
export function checkPeerPolicy({ manifest, targetUrl }) {
  let u
  try {
    u = new URL(targetUrl)
  } catch {
    return { allowed: false, reason: 'invalid_url' }
  }
  const origin = u.origin
  const allowed = (manifest?.allowed_peers || []).map(normalizeOrigin).filter(Boolean)
  const denied = (manifest?.peer_policy?.deny_origins || []).map(normalizeOrigin).filter(Boolean)
  if (denied.includes(origin)) return { allowed: false, reason: 'origin_denied', origin }
  if (!allowed.includes(origin)) return { allowed: false, reason: 'peer_not_allowed', origin }
  const networkName = resolveNetworkNameFromUrl(u)
  if (!networkName) return { allowed: false, reason: 'missing_network_name', origin }
  return { allowed: true, origin, networkName }
}

// ---------------------------------------------------------------------------
// Private context (sly_data) — deny by default, named fields only
// ---------------------------------------------------------------------------
export function resolveSlyAllow(slyPolicy, networkName) {
  const list = slyPolicy?.allow?.[networkName]
  return Array.isArray(list) ? list : []
}

/**
 * Build the context that may be forwarded to a peer network.
 * Only fields explicitly named on the card AND allowed for that destination
 * network pass. Everything else stays home.
 */
export function filterForwardContext({ careState, fields, networkName, slyPolicy }) {
  const allowedFields = resolveSlyAllow(slyPolicy, networkName)
  const requested = Array.isArray(fields) ? fields : []
  if (requested.length === 0) return { ok: false, error: 'fields_required', allowedFields }
  const denied = requested.filter((f) => !allowedFields.includes(f))
  if (denied.length > 0) return { ok: false, error: 'read_not_allowed', denied, allowedFields }

  const meds = (careState?.meds || []).map((m) => ({
    name: m.name,
    nameEn: m.nameEn,
    dose: m.dose,
    schedule: m.schedule,
    scheduleEn: m.scheduleEn,
    newlyPrescribed: Boolean(m.newlyPrescribed),
  }))
  const data = {}
  for (const f of requested) {
    if (f === 'meds') data.meds = meds
    else if (f === 'newMed') data.newMed = meds.find((m) => m.newlyPrescribed) || null
    else if (f === 'schedule') data.schedule = careState?.schedule ?? null
    else if (f === 'notes') data.notes = careState?.notes ?? []
  }
  return { ok: true, fields: requested, data, allowedFields }
}

/** Reject requests that look like they carry contact / ID / payment details. */
export function sanitizeRequestText(text) {
  const clean = String(text ?? '').trim()
  if (!clean) return { ok: false, error: 'empty_request' }
  if (clean.length > 600) return { ok: false, error: 'request_too_long' }
  const phone = /\b0?\d{2,3}[-.\s]?\d{3,4}[-.\s]?\d{4}\b/
  const email = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
  const sensitive =
    /주민등록|resident\s*registration|집\s*주소|home\s*address|카드\s*번호|card\s*number|계좌\s*번호|bank\s*account|건강보험증\s*번호/i
  if (phone.test(clean) || email.test(clean) || sensitive.test(clean)) {
    return { ok: false, error: 'private_info_in_request' }
  }
  return { ok: true, text: clean }
}

// ---------------------------------------------------------------------------
// Consent diff (F2) and rejection reasons as session rules (F3)
// ---------------------------------------------------------------------------

/** Reasons a guardian can give when denying a consent card. */
export const REJECTION_REASONS = ['too_much_info', 'dont_send_to_site', 'not_now']

/**
 * Compare what this hop wants to read with what this site already knows in the
 * current session: new this time / already shared with this site / never shared.
 */
export function computeConsentDiff({ previousFields = [], requestedFields = [], neverSharedFields = [] } = {}) {
  const prev = new Set(previousFields)
  const requested = [...new Set(requestedFields)]
  const newFields = requested.filter((f) => !prev.has(f))
  const knownFields = requested.filter((f) => prev.has(f))
  const neverShared = [...new Set(neverSharedFields)]
  return {
    newFields,
    knownFields,
    neverSharedFields: neverShared,
    summary: { new: newFields.length, alreadyShared: knownFields.length, neverShared: neverShared.length },
  }
}

/**
 * F3: "Too much information" → the next card for that site suggests fewer
 * fields (the first half of the requested list, at least one). Other reasons
 * leave the list untouched.
 */
export function applyRejectionRule({ reason = '', suggestedFields = [] } = {}) {
  const fields = [...new Set(suggestedFields)]
  if (reason === 'too_much_info' && fields.length > 1) {
    const keep = Math.max(1, Math.ceil(fields.length / 2))
    return {
      fields: fields.slice(0, keep),
      reduced: true,
      rule: { reason: 'too_much_info', from: fields.length, to: keep },
    }
  }
  return { fields, reduced: false, rule: null }
}

// ---------------------------------------------------------------------------
// Consent registry — per-hop, origin-scoped, purpose-bound, session-scoped
// ---------------------------------------------------------------------------
export function createConsentRegistry({ ttlMs = 30 * 60 * 1000, now = () => Date.now() } = {}) {
  const sessions = new Map()
  // sidHash (sha256('care-relay-session:' + sessionId)) -> until (ms). Only the
  // hash is kept: the raw session id never appears in the revocation list.
  const revocations = new Map()
  let grantSeq = 1

  function sessionSidHash(sessionId) {
    return sha256('care-relay-session:' + String(sessionId || ''))
  }

  /** Revoke every session receipt minted for this session (until = now + ttl). */
  function revokeSession(sessionId, { untilMs = null } = {}) {
    if (!sessionId) return null
    const sidHash = sessionSidHash(sessionId)
    const until = untilMs ?? now() + ttlMs
    revocations.set(sidHash, until)
    return { sidHash, until: new Date(until).toISOString() }
  }

  /** Active revocations, hashes only. */
  function listRevocations(at = now()) {
    const out = []
    for (const [sidHash, until] of revocations.entries()) {
      if (until > at) out.push({ sidHash, until: new Date(until).toISOString() })
    }
    return out
  }

  function getOrCreate(sessionId) {
    if (!sessions.has(sessionId)) {
      sessions.set(sessionId, {
        consents: new Map(), // origin -> [ { scope, purpose, fields, label, parentGrantId, expiresAt, decidedAt } ]
        grants: new Map(), // grantId -> { ... }
        denied: new Set(), // origins denied at least once (informational)
        rules: new Map(), // origin -> { reason, at }  (F3 session rules)
        shared: new Map(), // origin -> [fields] shared so far in this session (F2 diff)
        createdAt: now(),
      })
    }
    return sessions.get(sessionId)
  }

  function normalizeFields(fields) {
    if (!Array.isArray(fields)) return null
    return [...new Set(fields.map(String))]
  }

  function consentRows(s, origin) {
    const rows = s.consents.get(origin) || []
    return rows.filter((r) => r.expiresAt > now())
  }

  function checkBound({ grant, purpose, requested, origin }) {
    // Purpose binding: a card is approved for one purpose. A grant whose fields
    // were not bound (legacy API calls without `fields`) keeps the old
    // origin-scoped behaviour for that purpose.
    if (grant.purpose && purpose && grant.purpose !== purpose && (grant.scope === 'once' || Array.isArray(grant.fields))) {
      return { allowed: false, reason: 'purpose_mismatch', origin, expectedPurpose: grant.purpose }
    }
    if (Array.isArray(grant.fields) && requested) {
      const outside = requested.filter((f) => !grant.fields.includes(f))
      if (outside.length > 0) return { allowed: false, reason: 'field_not_allowed', origin, denied: outside, allowedFields: grant.fields }
    }
    return { ok: true }
  }

  function rememberShared(s, origin, fields) {
    if (!Array.isArray(fields) || fields.length === 0) return
    const prev = s.shared.get(origin) || []
    s.shared.set(origin, [...new Set([...prev, ...fields])])
  }

  function decide({
    sessionId,
    origin,
    decision,
    purpose = '',
    label = '',
    allowedOrigins = [],
    fields = null,
    reason = '',
    parentGrantId = null,
    cardHash = '',
  }) {
    if (!sessionId) return { ok: false, error: 'missing_session' }
    const normOrigin = normalizeOrigin(origin)
    const allowed = allowedOrigins.map(normalizeOrigin).filter(Boolean)
    if (!normOrigin || !allowed.includes(normOrigin)) {
      return { ok: false, error: 'peer_not_allowed', origin: normOrigin }
    }
    const s = getOrCreate(sessionId)

    if (decision === 'deny') {
      const why = String(reason || '')
      // "Not now" is not remembered at all: the next request asks again.
      if (why !== 'not_now') s.denied.add(normOrigin)
      if (why === 'too_much_info' || why === 'dont_send_to_site') {
        s.rules.set(normOrigin, { reason: why, at: now() })
      }
      // "Don't send to this site" also revokes every session receipt already
      // minted for this session, so the peer refuses them with receipt_revoked.
      let revoked = null
      if (why === 'dont_send_to_site') revoked = revokeSession(sessionId)
      const rule = s.rules.get(normOrigin) || null
      return {
        ok: true,
        allowed: false,
        decision: 'deny',
        origin: normOrigin,
        reason: why || null,
        rule: rule ? { ...rule } : null,
        ...(revoked ? { revokedSession: revoked.sidHash } : {}),
      }
    }

    const bound = normalizeFields(fields)

    if (decision === 'allow-once') {
      const grantId = `g_${now()}_${grantSeq++}`
      const grant = {
        id: grantId,
        origin: normOrigin,
        sessionId,
        scope: 'once',
        used: false,
        purpose,
        fields: bound,
        label,
        parentGrantId: parentGrantId || null,
        cardHash: String(cardHash || ''),
        createdAt: now(),
        expiresAt: now() + ttlMs,
      }
      s.grants.set(grantId, grant)
      return {
        ok: true,
        allowed: true,
        decision,
        scope: 'once',
        grantId,
        origin: normOrigin,
        purpose,
        fields: bound,
        cardHash: grant.cardHash,
        expiresAt: grant.expiresAt,
      }
    }

    if (decision === 'allow-session') {
      const row = {
        scope: 'session',
        origin: normOrigin,
        purpose,
        fields: bound,
        label,
        parentGrantId: parentGrantId || null,
        cardHash: String(cardHash || ''),
        decidedAt: now(),
        expiresAt: now() + ttlMs,
      }
      // One row per (origin, purpose): approving a second purpose for the same
      // site does not erase the first approval.
      const rows = (s.consents.get(normOrigin) || []).filter((r) => r.expiresAt > now() && r.purpose !== purpose)
      rows.push(row)
      s.consents.set(normOrigin, rows)
      return {
        ok: true,
        allowed: true,
        decision,
        scope: 'session',
        origin: normOrigin,
        purpose,
        fields: bound,
        cardHash: row.cardHash,
        expiresAt: row.expiresAt,
      }
    }

    // F1 · Re-delegation with scope attenuation: a peer site hands the same
    // purpose on to another allowed site. The new grant may only SHRINK the
    // fields of its parent grant — never widen them.
    if (decision === 'delegate') {
      const parent = parentGrantId ? s.grants.get(parentGrantId) || null : null
      if (!parent) return { ok: false, error: 'invalid_parent_grant', origin: normOrigin }
      if (parent.used) return { ok: false, error: 'grant_used', origin: normOrigin }
      if (parent.expiresAt <= now()) return { ok: false, error: 'grant_expired', origin: normOrigin }
      if (parent.purpose && purpose && parent.purpose !== purpose) {
        return { ok: false, error: 'purpose_mismatch', origin: normOrigin, expectedPurpose: parent.purpose }
      }
      if (!bound || bound.length === 0) return { ok: false, error: 'fields_required', origin: normOrigin }
      const parentFields = Array.isArray(parent.fields) ? parent.fields : null
      if (!parentFields) return { ok: false, error: 'scope_escalation', origin: normOrigin, parentFields: null }
      const wider = bound.filter((f) => !parentFields.includes(f))
      if (wider.length > 0) {
        return { ok: false, error: 'scope_escalation', origin: normOrigin, escalated: wider, parentFields }
      }
      const grantId = `g_${now()}_${grantSeq++}`
      const grant = {
        id: grantId,
        origin: normOrigin,
        sessionId,
        scope: 'once',
        used: false,
        purpose: parent.purpose || purpose,
        fields: bound,
        label,
        parentGrantId: parent.id,
        delegated: true,
        cardHash: String(cardHash || ''),
        createdAt: now(),
        expiresAt: now() + ttlMs,
      }
      s.grants.set(grantId, grant)
      return {
        ok: true,
        allowed: true,
        decision: 'delegate',
        scope: 'once',
        grantId,
        origin: normOrigin,
        purpose: grant.purpose,
        fields: bound,
        parentGrantId: parent.id,
        cardHash: grant.cardHash,
        expiresAt: grant.expiresAt,
      }
    }

    return { ok: false, error: 'invalid_decision' }
  }

  /**
   * Authorize a hop.
   *  - a rejection rule "don't send to this site" blocks it for the session
   *  - a matching session consent (same origin + purpose) → allowed, scope 'session'
   *  - otherwise a matching unconsumed grant (allow-once / delegate) → allowed and consumed
   *  - purpose or field outside the approved card → refused (purpose_mismatch / field_not_allowed)
   *  - approval for any other origin never carries over.
   */
  function authorize({ sessionId, origin, grantId, allowedOrigins = [], purpose = '', fields = null }) {
    const normOrigin = normalizeOrigin(origin)
    const allowed = allowedOrigins.map(normalizeOrigin).filter(Boolean)
    if (!normOrigin || !allowed.includes(normOrigin)) {
      return { allowed: false, reason: 'peer_not_allowed', origin: normOrigin }
    }
    if (!sessionId) return { allowed: false, reason: 'consent_required', origin: normOrigin }
    const s = sessions.get(sessionId)
    if (!s) return { allowed: false, reason: 'consent_required', origin: normOrigin }

    // F3: a rejection reason remembered for this origin wins over any approval.
    if (s.rules.get(normOrigin)?.reason === 'dont_send_to_site') {
      return { allowed: false, reason: 'deny_by_user_rule', origin: normOrigin }
    }

    const requested = normalizeFields(fields)

    const rows = consentRows(s, normOrigin)
    if (rows.length > 0) {
      const samePurpose = purpose ? rows.find((r) => r.purpose === purpose) : rows[0]
      // Legacy rows (decided without a field list) keep the origin-scoped behaviour.
      const legacy = rows.find((r) => r.fields === null)
      const row = samePurpose || legacy
      if (row) {
        const bound = checkBound({ grant: row, purpose, requested, origin: normOrigin })
        if (!bound.ok) return bound
        rememberShared(s, normOrigin, requested)
        return {
          allowed: true,
          scope: 'session',
          origin: normOrigin,
          purpose: row.purpose || purpose || '',
          fields: row.fields || requested || null,
          parentGrantId: row.parentGrantId || null,
          cardHash: row.cardHash || '',
          expiresAt: row.expiresAt,
          grantId: null,
          sessionId,
        }
      }
      // The site was allowed for a different purpose only.
      return { allowed: false, reason: 'purpose_mismatch', origin: normOrigin, expectedPurpose: rows[0].purpose || '' }
    }

    if (grantId) {
      const g = s.grants.get(grantId)
      if (!g) return { allowed: false, reason: 'invalid_grant', origin: normOrigin }
      if (g.origin !== normOrigin) return { allowed: false, reason: 'grant_origin_mismatch', origin: normOrigin }
      if (g.used) return { allowed: false, reason: 'grant_used', origin: normOrigin }
      if (g.expiresAt <= now()) return { allowed: false, reason: 'grant_expired', origin: normOrigin }
      const bound = checkBound({ grant: g, purpose, requested, origin: normOrigin })
      if (!bound.ok) return bound
      g.used = true
      g.usedAt = now()
      rememberShared(s, normOrigin, requested)
      return {
        allowed: true,
        scope: 'once',
        origin: normOrigin,
        grantId: g.id,
        purpose: g.purpose || purpose || '',
        fields: g.fields || requested || null,
        parentGrantId: g.parentGrantId || null,
        cardHash: g.cardHash || '',
        expiresAt: g.expiresAt,
        sessionId,
      }
    }
    return { allowed: false, reason: 'consent_required', origin: normOrigin }
  }

  function getSession(sessionId) {
    const s = sessions.get(sessionId)
    if (!s) {
      return { sessionId, consents: [], pendingGrants: 0, denied: [], rules: [], shared: {} }
    }
    const consents = []
    for (const rows of s.consents.values()) {
      for (const c of rows) {
        if (c.expiresAt <= now()) continue
        consents.push({
          origin: c.origin ?? null,
          scope: c.scope,
          purpose: c.purpose,
          fields: c.fields,
          label: c.label,
          decidedAt: new Date(c.decidedAt).toISOString(),
        })
      }
    }
    return {
      sessionId,
      consents,
      pendingGrants: [...s.grants.values()].filter((g) => !g.used && g.expiresAt > now()).length,
      denied: [...s.denied],
      rules: [...s.rules.entries()].map(([origin, r]) => ({ origin, reason: r.reason, at: new Date(r.at).toISOString() })),
      shared: Object.fromEntries([...s.shared.entries()].map(([origin, fields]) => [origin, [...fields]])),
    }
  }

  function resetSession(sessionId) {
    sessions.delete(sessionId)
    return { ok: true }
  }

  return { decide, authorize, getSession, resetSession, revokeSession, listRevocations }
}

// ---------------------------------------------------------------------------
// Audit log — append-only hash chain
// ---------------------------------------------------------------------------
export function auditEntryHash(entry, prevHash) {
  const payload = JSON.stringify({
    seq: entry.seq,
    ts: entry.ts,
    prevHash,
    type: entry.type || '',
    sessionId: entry.sessionId || '',
    origin: entry.origin || '',
    network: entry.network || '',
    action: entry.action || '',
    purpose: entry.purpose || '',
    decision: entry.decision || '',
    fields: Array.isArray(entry.fields) ? entry.fields : [],
    outcome: entry.outcome || '',
    requestHash: entry.requestHash || '',
    replyHash: entry.replyHash || '',
    error: entry.error || '',
    // Optional fields are only hashed when present, so older entries keep the
    // same digest and chain verification stays backward compatible.
    ...(entry.parentGrantId ? { parentGrantId: entry.parentGrantId } : {}),
    ...(entry.runtime ? { runtime: entry.runtime } : {}),
  })
  return sha256(payload)
}

export function appendAuditEntry(entries, partial, now = () => new Date()) {
  const prevHash = entries.length ? entries[entries.length - 1].hash : 'GENESIS'
  const ts = partial.ts || now().toISOString()
  const seq = entries.length + 1
  const base = { ...partial, seq, ts, prevHash }
  const hash = auditEntryHash(base, prevHash)
  const entry = { ...base, hash }
  entries.push(entry)
  return entry
}

export function verifyAuditChain(entries) {
  let prevHash = 'GENESIS'
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]
    if (e.seq !== i + 1) return { valid: false, at: e.seq, reason: 'seq_mismatch' }
    if (e.prevHash !== prevHash) return { valid: false, at: e.seq, reason: 'prev_hash_mismatch' }
    const expected = auditEntryHash(e, prevHash)
    if (expected !== e.hash) return { valid: false, at: e.seq, reason: 'hash_mismatch' }
    prevHash = e.hash
  }
  return { valid: true }
}
