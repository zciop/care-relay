// 돌봄 릴레이 — 보호자 대시보드 (브라우저)
// - Every third-party contact goes through a <care-consent-card> first.
// - Hops run in the BROWSER: ./runtime/care-runtime.js loads the peer
//   manifest + network, verifies their SHA-256 pins (fail-closed) and calls the
//   peer's same-origin actions with CORS. The server only stores state + audit.
// - Consent is per hop, per origin and purpose-bound (F1), remembered per
//   origin for this session only; a rejection reason becomes a session rule (F3)
//   and the card shows a consent diff (new / already shared / never shared, F2).
// - Reads are deny-by-default (sly_data); the card names the exact fields.
// - Same-origin writes always ask with the browser confirmation modal.
// - Every consent, hop, integrity check, blocked injection and write lands in the hash-chained audit log.
// - KO / EN language switch (English is the default for non-Korean browsers).
import { STRINGS, detectLang, t } from './i18n.js'
import { createCareRuntime } from './runtime/care-runtime.js'
import { applyRejectionRule, computeConsentDiff } from './runtime/lib/policy.mjs'
import { buildConsentCardJson, validateCardJson } from './runtime/lib/card-json.mjs'

const careRuntime = createCareRuntime()

const $ = (id) => document.getElementById(id)

const PRIVATE_FIELDS = {
  ko: ['보호자 연락처', '집 주소', '주민등록번호', '건강보험증 번호', '비밀번호 · 결제 정보'],
  en: ['Guardian contact', 'Home address', 'Resident ID', 'Insurance ID', 'Passwords · payment details'],
}

const state = {
  lang: 'ko',
  sessionId: null,
  careState: null,
  links: null,
  session: null,
  audit: null,
  integrity: null,
  pendingConsent: null,
  pendingConfirm: null,
  lastFacts: null,
  lastHop: null,
  lastCard: null,
  driftPending: null,
  busy: false,
}

const T = (key, vars) => t(state.lang, key, vars)

function friendly(code) {
  if (!code) return T('error.unknown')
  const key = `error.${code}`
  if ((STRINGS[state.lang] && STRINGS[state.lang][key]) || STRINGS.ko[key]) return T(key)
  return code
}

async function api(path, body) {
  const init =
    body === undefined
      ? { method: 'GET' }
      : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
  try {
    const res = await fetch(path, init)
    const json = await res.json().catch(() => ({}))
    return { status: res.status, json }
  } catch {
    return { status: 0, json: { ok: false, error: 'network_error' } }
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text !== undefined) node.textContent = text
  return node
}

function addMessage(kind, text) {
  const chat = $('chat')
  const div = el('div', `msg ${kind}`, text)
  chat.appendChild(div)
  chat.scrollTop = chat.scrollHeight
  return div
}

function addReplyBubble(label, host, scope, reply, byokNote) {
  const chat = $('chat')
  const div = el('div', 'msg reply')
  const who = el('div', 'who')
  who.appendChild(document.createTextNode(label))
  const code = el('code', '', host)
  who.appendChild(code)
  const scopeChip = el('span', `scope ${scope === 'once' ? 'once' : ''}`, scope === 'session' ? T('scope.session') : T('scope.once'))
  who.appendChild(scopeChip)
  div.appendChild(who)
  div.appendChild(el('div', '', reply))
  if (byokNote) div.appendChild(el('div', 'byok-note', byokNote))
  const actions = el('div', 'reply-actions')
  div.appendChild(actions)
  chat.appendChild(div)
  chat.scrollTop = chat.scrollHeight
  return { div, actions }
}

// ---------------------------------------------------------------------------
// language (KO / EN)
// ---------------------------------------------------------------------------
function initLang() {
  let stored = null
  try {
    stored = localStorage.getItem('careRelay.lang')
  } catch {
    /* ignore */
  }
  const query = new URLSearchParams(location.search).get('lang')
  state.lang = detectLang({ query, stored, navigatorLang: navigator.language })
}

function updateLangButtons() {
  for (const b of document.querySelectorAll('[data-lang-btn]')) {
    const active = b.getAttribute('data-lang-btn') === state.lang
    b.classList.toggle('active', active)
    b.setAttribute('aria-pressed', active ? 'true' : 'false')
  }
}

function applyLanguage() {
  document.documentElement.lang = state.lang
  document.title = T('doc.title')
  for (const node of document.querySelectorAll('[data-i18n]')) {
    node.textContent = T(node.getAttribute('data-i18n'))
  }
  for (const node of document.querySelectorAll('[data-i18n-html]')) {
    node.innerHTML = T(node.getAttribute('data-i18n-html'))
  }
  for (const node of document.querySelectorAll('[data-i18n-placeholder]')) {
    node.setAttribute('placeholder', T(node.getAttribute('data-i18n-placeholder')))
  }
  const langSwitch = $('langSwitch')
  if (langSwitch) langSwitch.setAttribute('aria-label', T('lang.label'))
  updateLangButtons()
}

function setLang(lang) {
  state.lang = lang === 'en' ? 'en' : 'ko'
  try {
    localStorage.setItem('careRelay.lang', state.lang)
  } catch {
    /* ignore */
  }
  try {
    const url = new URL(location.href)
    url.searchParams.set('lang', state.lang)
    history.replaceState(null, '', url)
  } catch {
    /* ignore */
  }
  applyLanguage()
  $('integrityNote').hidden = true
  if (state.careState) renderCareState()
  if (state.session) renderSession()
  if (state.audit) renderAudit()
  if (state.integrity) renderIntegrity()
}

// ---------------------------------------------------------------------------
// consent card
// ---------------------------------------------------------------------------
function askConsent(spec) {
  return new Promise((resolve) => {
    state.pendingConsent = { resolve, card: spec.card || null }
    const card = $('consentCard')
    card.setAttribute('lang', state.lang)
    card.setAttribute('origin', new URL(spec.origin).host)
    card.setAttribute('label', spec.label)
    card.setAttribute('purpose', spec.purpose)
    card.setAttribute('request', spec.request)
    card.setAttribute('reads', JSON.stringify(spec.reads || []))
    card.setAttribute('private-fields', JSON.stringify(PRIVATE_FIELDS[state.lang]))
    // F1 · purpose-bound delegation line (fields approved on this card).
    card.setAttribute('delegation', String((spec.fields || []).length))
    // F2 · consent diff against what this site already knows in this session.
    if (spec.diff) card.setAttribute('diff', JSON.stringify(spec.diff))
    else card.removeAttribute('diff')
    // F3 · a remembered rejection reason changes this card.
    if (spec.lastRule === 'too_much_info') {
      card.setAttribute('last-rule', 'too_much_info')
      card.setAttribute('field-count', String((spec.fields || []).length))
    } else {
      card.removeAttribute('last-rule')
      card.removeAttribute('field-count')
    }
    // v3 · the minimal Consent Card JSON: shown by the component, hashed into
    // the card's `hash`, posted with the decision and bound into the receipt.
    if (spec.card) card.setAttribute('card', JSON.stringify(spec.card))
    else card.removeAttribute('card')
    card.hidden = false
  })
}

// F3 · rejection reason chips shown after Deny; the choice becomes a session rule.
function askRejectionReason() {
  return new Promise((resolve) => {
    const chat = $('chat')
    const box = el('div', 'msg system reject-box')
    box.appendChild(el('div', '', T('reject.prompt')))
    const row = el('div', 'reject-chips')
    const options = [
      { reason: 'too_much_info', label: T('reject.tooMuch') },
      { reason: 'dont_send_to_site', label: T('reject.dontSend') },
      { reason: 'not_now', label: T('reject.notNow') },
    ]
    for (const opt of options) {
      const b = el('button', 'chip-btn', opt.label)
      b.type = 'button'
      b.addEventListener('click', () => {
        box.remove()
        resolve(opt.reason)
      })
      row.appendChild(b)
    }
    const skip = el('button', 'chip-btn skip', T('reject.skip'))
    skip.type = 'button'
    skip.addEventListener('click', () => {
      box.remove()
      resolve('')
    })
    row.appendChild(skip)
    box.appendChild(row)
    chat.appendChild(box)
    chat.scrollTop = chat.scrollHeight
  })
}

document.addEventListener('care-consent-decision', (e) => {
  const pending = state.pendingConsent
  state.pendingConsent = null
  if (pending) pending.resolve(e.detail)
})

// ---------------------------------------------------------------------------
// write confirmation modal
// ---------------------------------------------------------------------------
function confirmWrite({ title, sub, actionName, args }) {
  return new Promise((resolve) => {
    state.pendingConfirm = { resolve }
    $('confirmTitle').textContent = title
    $('confirmSub').textContent = sub
    $('confirmDest').textContent = location.host
    $('confirmAction').textContent = actionName
    $('confirmArgs').textContent = JSON.stringify(args, null, 2)
    $('confirmModal').hidden = false
  })
}

$('confirmYes').addEventListener('click', () => {
  $('confirmModal').hidden = true
  const p = state.pendingConfirm
  state.pendingConfirm = null
  if (p) p.resolve(true)
})
$('confirmNo').addEventListener('click', () => {
  $('confirmModal').hidden = true
  const p = state.pendingConfirm
  state.pendingConfirm = null
  if (p) p.resolve(false)
})

// ---------------------------------------------------------------------------
// BYOK (key stays in this browser tab and goes only to the chosen router)
// ---------------------------------------------------------------------------
function loadByok() {
  try {
    $('byokUse').checked = sessionStorage.getItem('careRelay.byok.use') === '1'
    $('byokUrl').value = sessionStorage.getItem('careRelay.byok.url') || 'https://api.openai.com/v1'
    $('byokModel').value = sessionStorage.getItem('careRelay.byok.model') || 'gpt-4o-mini'
    $('byokKey').value = sessionStorage.getItem('careRelay.byok.key') || ''
  } catch {
    /* ignore */
  }
}
function saveByok() {
  try {
    sessionStorage.setItem('careRelay.byok.use', $('byokUse').checked ? '1' : '0')
    sessionStorage.setItem('careRelay.byok.url', $('byokUrl').value.trim())
    sessionStorage.setItem('careRelay.byok.model', $('byokModel').value.trim())
    sessionStorage.setItem('careRelay.byok.key', $('byokKey').value.trim())
  } catch {
    /* ignore */
  }
}
for (const id of ['byokUse', 'byokUrl', 'byokModel', 'byokKey']) $(id).addEventListener('change', saveByok)

async function maybeRephrase(reply) {
  const use = $('byokUse').checked
  const key = $('byokKey').value.trim()
  const base = ($('byokUrl').value.trim() || 'https://api.openai.com/v1').replace(/\/+$/, '')
  const model = $('byokModel').value.trim() || 'gpt-4o-mini'
  if (!use || !key) return { used: false, text: reply }
  try {
    const res = await fetch(`${base}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        messages: [
          { role: 'system', content: T('byok.rephrasePrompt') },
          { role: 'user', content: reply },
        ],
      }),
    })
    if (!res.ok) return { used: false, text: reply }
    const json = await res.json()
    const text = json?.choices?.[0]?.message?.content?.trim()
    return text ? { used: true, text } : { used: false, text: reply }
  } catch {
    return { used: false, text: reply }
  }
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------
function medLine(m) {
  if (state.lang === 'en') return `${m.nameEn || m.name} ${m.dose} (${m.scheduleEn || m.schedule})`
  return `${m.name} ${m.dose} (${m.schedule})`
}

function entityLabel(entity) {
  return state.lang === 'en' ? entity.labelEn || entity.label : entity.label
}

function slotLabel(slot) {
  return state.lang === 'en' ? slot.labelEn || slot.label : slot.label
}

function slotWindow(slot) {
  return state.lang === 'en' ? slot.windowEn || slot.window : slot.window
}

function renderCareState() {
  const card = $('medsCard')
  const cs = state.careState
  if (!cs) return
  card.innerHTML = ''
  for (const m of cs.meds) {
    const row = el('div', 'med')
    const left = el('b', '', state.lang === 'en' ? `${m.nameEn || m.name} ${m.dose}` : `${m.name} ${m.dose}`)
    if (m.newlyPrescribed) left.appendChild(el('span', 'new-tag', T('med.newTag')))
    row.appendChild(left)
    row.appendChild(el('span', '', state.lang === 'en' ? m.scheduleEn || m.schedule : m.schedule))
    card.appendChild(row)
  }
  const sched = el(
    'div',
    'empty',
    T('med.scheduleLine', {
      refill: state.lang === 'en' ? cs.schedule.nextRefillLabelEn || cs.schedule.nextRefillLabel : cs.schedule.nextRefillLabel,
      appointment:
        state.lang === 'en' ? cs.schedule.nextAppointmentEn || cs.schedule.nextAppointment : cs.schedule.nextAppointment,
    }),
  )
  sched.style.marginTop = '8px'
  card.appendChild(sched)
  if (cs.pickupConfirmed) {
    const p = cs.pickupConfirmed
    card.appendChild(el('div', 'pickup-banner', T('med.pickupBanner', { label: slotLabel(p), window: slotWindow(p) })))
  }
  if (cs.guardianNotes?.length) {
    const lastNote = cs.guardianNotes[cs.guardianNotes.length - 1]
    card.appendChild(el('div', 'pickup-banner', T('med.noteBanner', { count: cs.guardianNotes.length, text: lastNote.text })))
  }
}

function renderSession() {
  const pill = $('sessionPill')
  pill.removeAttribute('data-i18n')
  pill.textContent = T('session.pill', { id: state.sessionId.slice(0, 8) })
  const card = $('consentsCard')
  card.innerHTML = ''
  const consents = state.session?.consents || []
  if (consents.length === 0) {
    card.appendChild(el('div', 'empty', T('consents.empty')))
  } else {
    for (const c of consents) {
      const chip = el('span', 'consent-chip')
      chip.appendChild(document.createTextNode('✓ '))
      chip.appendChild(el('code', '', new URL(c.origin).host))
      chip.appendChild(document.createTextNode(` ${c.label || c.purpose || ''}`))
      card.appendChild(chip)
    }
  }
  const note = el('div', 'empty', T('consents.note'))
  note.style.marginTop = '8px'
  card.appendChild(note)
}

function auditTypeLabel(type) {
  const key = `audit.type.${type}`
  if ((STRINGS[state.lang] && STRINGS[state.lang][key]) || STRINGS.ko[key]) return T(key)
  return type
}

function renderAudit() {
  const a = state.audit
  if (!a) return
  const badge = $('chainBadge')
  badge.className = `badge ${a.chainValid ? 'ok' : 'bad'}`
  badge.textContent = a.chainValid ? T('audit.badgeOk') : T('audit.badgeBad', { reason: a.verification?.reason || 'invalid' })
  $('auditTotal').textContent = T('audit.total', { session: a.entries.length, total: a.total })
  const list = $('auditList')
  list.innerHTML = ''
  if (!a.entries.length) {
    list.appendChild(el('li', 'empty', T('audit.empty')))
    return
  }
  for (const e of [...a.entries].reverse()) {
    const li = el('li')
    const r1 = el('div', 'row1')
    r1.appendChild(el('span', '', `#${e.seq} ${auditTypeLabel(e.type)}`))
    const tagClass = e.outcome === 'ok' || e.outcome === 'allowed' ? e.type : e.outcome === 'denied' ? 'denied' : e.outcome
    r1.appendChild(el('span', `tag ${tagClass}`, `${e.decision || ''} · ${e.outcome}`))
    li.appendChild(r1)
    const r2 = el('div', 'row2')
    const where = e.network ? `${e.network}` : e.action ? e.action : ''
    let host = ''
    if (e.origin) {
      try {
        host = new URL(e.origin).host
      } catch {
        host = e.origin
      }
    }
    r2.textContent = `${where}${host ? ' @ ' + host : ''}${e.fields?.length ? ' · ' + T('audit.fields') + e.fields.join(', ') : ''}${e.error ? ' · ' + e.error : ''}`
    li.appendChild(r2)
    const r3 = el('div', 'row2')
    r3.appendChild(el('code', '', `${String(e.hash || '').slice(0, 12)}…`))
    r3.appendChild(document.createTextNode(` · ${new Date(e.ts).toLocaleTimeString(state.lang === 'en' ? 'en-US' : 'ko-KR')}`))
    if (e.requestPreview) {
      r3.appendChild(document.createTextNode(` · “${e.requestPreview.slice(0, 48)}${e.requestPreview.length > 48 ? '…' : ''}”`))
    }
    li.appendChild(r3)
    list.appendChild(li)
  }
}

function renderIntegrity() {
  const integ = state.integrity
  const badge = $('integrityBadge')
  const summary = $('integritySummary')
  const list = $('integrityList')
  if (!integ || !integ.artifacts) {
    badge.className = 'badge'
    badge.textContent = T('integrity.checking')
    return
  }
  badge.className = `badge ${integ.verified ? 'ok' : 'bad'}`
  badge.textContent = integ.verified ? T('integrity.badgeOk') : T('integrity.badgeBad')
  const okCount = integ.artifacts.filter((a) => a.ok).length
  summary.textContent = T('integrity.summary', { ok: okCount, total: integ.artifacts.length })
  list.innerHTML = ''
  for (const a of integ.artifacts) {
    const li = el('li', a.ok ? 'ok' : 'bad')
    li.appendChild(el('span', 'integrity-name', a.key))
    li.appendChild(el('code', '', a.actualSha256 ? `${a.actualSha256.slice(0, 10)}…` : '—'))
    li.appendChild(el('span', `integrity-mark ${a.ok ? 'okmark' : 'badmark'}`, a.ok ? '✓' : '✗'))
    if (!a.ok && a.reason) li.appendChild(el('div', 'integrity-reason', a.reason))
    list.appendChild(li)
  }
}

async function refreshAll() {
  const [care, sess, audit, integ] = await Promise.all([
    api('/api/care-state'),
    api(`/api/session?sessionId=${encodeURIComponent(state.sessionId)}`),
    api(`/api/audit?sessionId=${encodeURIComponent(state.sessionId)}`),
    api('/api/integrity'),
  ])
  if (care.json?.ok) state.careState = care.json.careState
  if (sess.json?.ok) state.session = sess.json.session
  if (audit.json?.ok) state.audit = audit.json
  if (integ.json?.ok) state.integrity = integ.json
  renderCareState()
  renderSession()
  renderAudit()
  renderIntegrity()
}

function setBusy(busy) {
  state.busy = busy
  for (const id of [
    'btnPharmacy',
    'btnClinic',
    'btnRefill',
    'btnNote',
    'chatSend',
    'btnVerifyIntegrity',
    'btnTamper',
    'btnDrift',
    'btnInjection',
  ]) {
    const b = $(id)
    if (b) b.disabled = busy
  }
  $('chatInput').disabled = busy
}

// ---------------------------------------------------------------------------
// the relay hop — runs in the BROWSER runtime (./runtime/care-runtime.js)
// ---------------------------------------------------------------------------
async function runHop(spec) {
  if (state.busy) return null
  setBusy(true)
  try {
    const session = state.session || { consents: [], rules: [], shared: {} }
    const rules = session.rules || []
    const siteRule = rules.find((r) => r.origin === spec.origin)
    // Remembered = a session consent for THIS origin and THIS purpose (F1).
    const remembered = (session.consents || []).some(
      (c) => c.origin === spec.origin && (!c.purpose || c.purpose === spec.purpose),
    )

    let fields = [...(spec.fields || [])]
    const lastRule = siteRule?.reason === 'too_much_info' ? 'too_much_info' : null
    if (lastRule) {
      // F3 · "too much information" → suggest fewer fields on the next card.
      fields = applyRejectionRule({ reason: 'too_much_info', suggestedFields: fields }).fields
    }

    let grantId = null
    if (siteRule?.reason === 'dont_send_to_site') {
      // F3 · remembered "don't send to this site": no card; the hop is refused.
    } else if (!remembered) {
      addMessage('system', T('chat.connecting', { label: spec.label }))
      const previousFields = (session.shared && session.shared[spec.origin]) || []
      const diff = computeConsentDiff({
        previousFields,
        requestedFields: fields,
        neverSharedFields: PRIVATE_FIELDS[state.lang],
      })
      const reads = (spec.reads || [])
        .filter((r) => !r.key || fields.includes(r.key))
        .map((r) => ({
          ...r,
          chip: diff.newFields.includes(r.key) ? 'new' : diff.knownFields.includes(r.key) ? 'known' : undefined,
        }))
      // v3 · Consent Card minimal JSON (14 required fields + hash).
      const networkName = String(spec.networkPath || '').replace(/^\//, '')
      const cardObj = await buildConsentCardJson({
        id: `cc_${Date.now()}_${Math.floor(Math.random() * 10000)}`,
        session: state.sessionId,
        createdAt: new Date().toISOString(),
        origin: spec.origin,
        host: new URL(spec.origin).host,
        network: networkName,
        purpose: spec.purpose,
        requestText: spec.request,
        fields,
        reads,
        neverShared: PRIVATE_FIELDS[state.lang],
        diff: { new: diff.summary.new, already_shared: diff.summary.alreadyShared, never_shared: diff.summary.neverShared },
        scopeKind: 'allow-once',
        ttl: 1800,
        lastRule: lastRule ? { reason: 'too_much_info', from: (spec.fields || []).length, to: fields.length } : null,
      })
      const detail = await askConsent({ ...spec, fields, reads, diff, lastRule, card: cardObj })
      if (detail.decision === 'deny') {
        addMessage('system', T('chat.denied'))
        const reason = await askRejectionReason()
        const deniedCard = await buildConsentCardJson({
          id: cardObj.id,
          session: state.sessionId,
          createdAt: cardObj.created_at,
          origin: spec.origin,
          host: new URL(spec.origin).host,
          network: networkName,
          purpose: spec.purpose,
          requestText: spec.request,
          fields,
          reads,
          neverShared: PRIVATE_FIELDS[state.lang],
          diff: { new: diff.summary.new, already_shared: diff.summary.alreadyShared, never_shared: diff.summary.neverShared },
          scopeKind: 'deny',
          ttl: 0,
          lastRule: cardObj.last_rule,
          denial: { reason: reason || null, rule_saved: reason !== 'not_now' && Boolean(reason) },
        })
        const denyRes = await api('/api/consent/decide', {
          sessionId: state.sessionId,
          origin: spec.origin,
          decision: 'deny',
          reason,
          purpose: spec.purpose,
          request: spec.request,
          label: spec.label,
          fields,
          card: deniedCard,
        })
        if (denyRes.json?.ok && denyRes.json.cardHash === deniedCard.hash) {
          deniedCard.denial = { ...deniedCard.denial, audit_chain: { seq: denyRes.json.auditSeq, chain_valid: true } }
          state.lastCard = deniedCard
        }
        if (reason === 'too_much_info') addMessage('system', T('reject.tooMuchSaved'))
        else if (reason === 'dont_send_to_site') addMessage('system', T('reject.dontSendSaved'))
        else if (reason === 'not_now') addMessage('system', T('reject.notNowSaved'))
        await refreshAll()
        return null
      }
      const decision = detail.decision === 'allow-session' ? 'allow-session' : 'allow-once'
      const decidedCard = await buildConsentCardJson({
        id: cardObj.id,
        session: state.sessionId,
        createdAt: cardObj.created_at,
        origin: spec.origin,
        host: new URL(spec.origin).host,
        network: networkName,
        purpose: spec.purpose,
        requestText: spec.request,
        fields,
        reads,
        neverShared: PRIVATE_FIELDS[state.lang],
        diff: { new: diff.summary.new, already_shared: diff.summary.alreadyShared, never_shared: diff.summary.neverShared },
        scopeKind: decision === 'allow-session' ? 'allow-session' : 'allow-once',
        ttl: 1800,
        lastRule: cardObj.last_rule,
        grant: { id: null, used: false },
      })
      const decRes = await api('/api/consent/decide', {
        sessionId: state.sessionId,
        origin: spec.origin,
        decision,
        purpose: spec.purpose,
        request: spec.request,
        label: spec.label,
        fields,
        card: decidedCard,
      })
      if (!decRes.json?.ok) {
        addMessage('error', T('chat.consentFailed', { error: friendly(decRes.json?.error) }))
        await refreshAll()
        return null
      }
      if (decRes.json.cardHash === decidedCard.hash) {
        decidedCard.grant = { id: decRes.json.grantId || null, used: false }
        decidedCard.audit_chain = { seq: decRes.json.auditSeq, chain_valid: true }
        state.lastCard = decidedCard
      }
      if (decision === 'allow-once') grantId = decRes.json.grantId
    } else {
      addMessage('system', T('chat.remembered', { host: new URL(spec.origin).host }))
    }

    const result = await careRuntime.runHop({
      sessionId: state.sessionId,
      origin: spec.origin,
      networkUrl: spec.origin + spec.networkPath,
      purpose: spec.purpose,
      request: spec.request,
      fields,
      grantId: grantId || undefined,
      lang: state.lang,
    })
    if (!result?.ok) {
      addMessage('error', T('chat.hopFailed', { error: friendly(result?.error) }))
      await refreshAll()
      return null
    }

    state.lastFacts = result.facts || {}
    state.lastHop = { origin: spec.origin, label: spec.label, network: result.network, scope: result.consentScope }
    const byok = await maybeRephrase(result.reply)
    const bubble = addReplyBubble(
      spec.label,
      new URL(spec.origin).host,
      result.consentScope,
      byok.text,
      byok.used ? T('byok.note') : '',
    )
    // v3 · receipt badge: the peer verified this receipt at its own door.
    if (result.receipt) {
      const badge = el(
        'div',
        'receipt-badge',
        T('receipt.badge', {
          jti: result.receipt.jti,
          fld: (result.receipt.fld || []).join(', '),
          site: spec.label,
        }),
      )
      bubble.div.insertBefore(badge, bubble.actions)
    }
    spec.after?.(result, bubble.actions)
    await refreshAll()
    return result
  } finally {
    setBusy(false)
  }
}

// ---------------------------------------------------------------------------
// flows
// ---------------------------------------------------------------------------
function interactionReads() {
  const cs = state.careState
  const current = cs.meds
    .filter((m) => !m.newlyPrescribed)
    .map(medLine)
    .join(' · ')
  const fresh = cs.meds.find((m) => m.newlyPrescribed)
  return [
    { key: 'meds', label: T('reads.currentMeds'), value: current || T('reads.none') },
    { key: 'newMed', label: T('reads.newMed'), value: fresh ? medLine(fresh) : T('reads.none') },
  ]
}

function pharmacyInteraction() {
  const cs = state.careState
  if (!cs) return
  const current = cs.meds
    .filter((m) => !m.newlyPrescribed)
    .map(medLine)
    .join(', ')
  return runHop({
    origin: originOf('pharmacy'),
    networkPath: '/care_pharmacy',
    label: entityLabel(cs.pharmacy),
    purpose: T('purpose.pharmacyInteraction'),
    request: T('request.pharmacyInteraction', { current }),
    reads: interactionReads(),
    fields: ['meds', 'newMed'],
    after(result, actions) {
      const b1 = el('button', '', T('action.clinicNext'))
      b1.type = 'button'
      b1.addEventListener('click', clinicCheck)
      const b2 = el('button', '', T('action.refillNext'))
      b2.type = 'button'
      b2.addEventListener('click', refillSlots)
      actions.append(b1, b2)
    },
  })
}

function clinicCheck() {
  const cs = state.careState
  if (!cs) return
  const fresh = cs.meds.find((m) => m.newlyPrescribed)
  const current = cs.meds.filter((m) => !m.newlyPrescribed)
  return runHop({
    origin: originOf('clinic'),
    networkPath: '/care_clinic',
    label: entityLabel(cs.clinic),
    purpose: T('purpose.clinicCheck'),
    request: T('request.clinicCheck'),
    reads: [
      { key: 'newMed', label: T('reads.newPrescription'), value: fresh ? medLine(fresh) : T('reads.none') },
      { key: 'meds', label: T('reads.currentMeds'), value: current.map(medLine).join(' · ') },
    ],
    fields: ['meds', 'newMed'],
    after(_result, actions) {
      const b = el('button', '', T('action.pharmacyNext'))
      b.type = 'button'
      b.addEventListener('click', pharmacyInteraction)
      actions.append(b)
    },
  })
}

function refillSlots() {
  const cs = state.careState
  if (!cs) return
  return runHop({
    origin: originOf('pharmacy'),
    networkPath: '/care_pharmacy',
    label: entityLabel(cs.pharmacy),
    purpose: T('purpose.refill'),
    request: T('request.refill'),
    reads: [{ key: 'meds', label: T('reads.currentMeds'), value: cs.meds.map(medLine).join(' · ') }],
    fields: ['meds'],
    after(result, actions) {
      const slots = result.facts?.slots || []
      for (const slot of slots) {
        const b = el('button', '', T('action.pickSlot', { label: slotLabel(slot) }))
        b.type = 'button'
        b.addEventListener('click', () => confirmPickup(slot))
        actions.append(b)
      }
      if (slots.length === 0) actions.append(el('span', 'empty', T('action.noSlots')))
    },
  })
}

async function confirmPickup(slot) {
  if (state.busy) return
  const label = slotLabel(slot)
  const win = slotWindow(slot)
  const ok = await confirmWrite({
    title: T('write.pickupTitle'),
    sub: T('write.pickupSub', { label, window: win }),
    actionName: 'confirm_pickup_time',
    args: { slotId: slot.id, slotLabel: label },
  })
  if (!ok) {
    addMessage('system', T('write.pickupCancelled'))
    return
  }
  const r = await api('/api/site-actions/confirm_pickup_time', {
    slotId: slot.id,
    confirmed: true,
    sessionId: state.sessionId,
  })
  if (r.json?.ok) {
    addMessage('system', T('write.pickupSaved', { label: slotLabel(r.json.pickup) }))
    const b = el('button', '', T('action.makeNote'))
    b.type = 'button'
    b.addEventListener('click', noteDraft)
    const last = $('chat').lastElementChild
    b.style.marginTop = '6px'
    b.style.display = 'inline-block'
    if (last) last.appendChild(b)
    await refreshAll()
  } else {
    addMessage('error', T('write.pickupFailed', { error: friendly(r.json?.error) }))
  }
}

async function noteDraft() {
  if (state.busy) return
  const cs = state.careState
  const pickup = cs?.pickupConfirmed
  const payload = {
    parentLabel: cs.parent.label,
    parentLabelEn: cs.parent.labelEn || 'Mother',
    pharmacyName: cs.pharmacy.name,
    pharmacyNameEn: cs.pharmacy.nameEn || 'Sunshine Pharmacy',
    dateLabel: cs.schedule.nextRefillLabel,
    dateLabelEn: cs.schedule.nextRefillLabelEn || cs.schedule.nextRefillLabel,
  }
  if (pickup) {
    payload.slotLabel = pickup.label
    payload.slotLabelEn = pickup.labelEn || pickup.label
  } else if (state.lastFacts?.slots?.length) {
    payload.slotLabel = state.lastFacts.slots[0].label
    payload.slotLabelEn = state.lastFacts.slots[0].labelEn || state.lastFacts.slots[0].label
    payload.dateLabel = state.lastFacts.nextRefillLabel || cs.schedule.nextRefillLabel
    payload.dateLabelEn = state.lastFacts.nextRefillLabelEn || cs.schedule.nextRefillLabelEn || payload.dateLabel
  }
  const r = await api('/api/note', payload)
  if (!r.json?.ok) {
    addMessage('error', T('write.noteDraftFailed', { error: friendly(r.json?.error) }))
    return
  }
  const text = r.json.text
  const shown =
    state.lang === 'en' && r.json.textEn
      ? `${text}\n${T('note.gloss')} ${r.json.textEn}\n\n${T('note.pending')}`
      : `${text}\n\n${T('note.pending')}`
  const bubble = addReplyBubble(T('note.writerLabel'), location.host, 'session', shown)
  const b = el('button', '', T('action.saveNote'))
  b.type = 'button'
  b.addEventListener('click', async () => {
    const ok = await confirmWrite({
      title: T('write.noteTitle'),
      sub: T('write.noteSub'),
      actionName: 'save_guardian_note',
      args: { text },
    })
    if (!ok) {
      addMessage('system', T('write.pickupCancelled'))
      return
    }
    const save = await api('/api/site-actions/save_guardian_note', {
      text,
      confirmed: true,
      sessionId: state.sessionId,
    })
    if (save.json?.ok) {
      addMessage('system', T('write.noteSaved'))
      await refreshAll()
    } else {
      addMessage('error', T('write.noteFailed', { error: friendly(save.json?.error) }))
    }
  })
  bubble.actions.append(b)
  $('chat').scrollTop = $('chat').scrollHeight
}

function originOf(kind) {
  const links = state.links
  if (!links) return ''
  const url = links.networks?.care_relay?.[kind]
  if (!url) return ''
  return new URL(url).origin
}

async function handleFreeText(text) {
  const value = text.trim()
  if (!value) return
  addMessage('user', value)
  if (/의원|처방|진료|의사|clinic|doctor|prescri/i.test(value)) return clinicCheck()
  if (/약국|상호작용|함께|같이|먹어도|interaction|pharmacy|together|safe to take|side effect/i.test(value)) {
    return pharmacyInteraction()
  }
  if (/수령|조제|픽업|받을\s*수|시간|refill|pickup|pick up|slot|available/i.test(value)) return refillSlots()
  if (/문자|안내|메시지|메모|초안|note|message|draft/i.test(value)) return noteDraft()
  addMessage('system', T('chat.fallback'))
}

// ---------------------------------------------------------------------------
// security demo: integrity + prompt injection
// ---------------------------------------------------------------------------
async function verifyIntegrityNow(manual = false) {
  if (state.busy) return
  setBusy(true)
  try {
    const res = await api('/api/integrity')
    if (res.json?.ok) {
      state.integrity = res.json
      renderIntegrity()
      if (manual) {
        const okCount = res.json.artifacts.filter((a) => a.ok).length
        if (res.json.verified) {
          addMessage('system', T('integrity.reverified', { ok: okCount, total: res.json.artifacts.length }))
        } else {
          addMessage('error', T('integrity.failed'))
        }
      }
    } else if (manual) {
      addMessage('error', T('integrity.failed'))
    }
  } finally {
    setBusy(false)
  }
}

async function runTamperSimulation() {
  if (state.busy) return
  setBusy(true)
  try {
    addMessage('system', T('tamper.intro'))
    // The tamper simulation runs through the browser runtime's own loader:
    // one peer file arrives altered in transit → SHA-256 pin mismatch → blocked.
    const j = await careRuntime.simulateTamper({ sessionId: state.sessionId, site: 'pharmacy', artifact: 'manifest' })
    if (j.blocked) {
      addMessage(
        'error',
        T('tamper.blocked', {
          artifact: j.artifact,
          expected: String(j.expectedSha256 || '').slice(0, 12),
          actual: String(j.actualSha256 || '').slice(0, 12),
          audit: j.auditSeq,
        }),
      )
      const note = $('integrityNote')
      note.hidden = false
      note.textContent = T('tamper.note', { artifact: j.artifact })
    } else {
      addMessage('error', T('tamper.notBlocked'))
    }
    await refreshAll()
  } finally {
    setBusy(false)
  }
}

// ---------------------------------------------------------------------------
// v3 · real on-disk drift → semantic diff → re-consent card
// ---------------------------------------------------------------------------
// Elide the shared prefix/suffix so the CHANGED segment is visible even when the
// change sits at the end of a long description (a plain slice(0, 80) showed two
// identical-looking strings).
function elidedChange(before, after, ctx = 26) {
  const a = String(before ?? '')
  const b = String(after ?? '')
  let p = 0
  while (p < a.length && p < b.length && a[p] === b[p]) p++
  let s = 0
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++
  const preStart = Math.max(0, p - ctx)
  const sufEnd = Math.min(a.length, a.length - s + ctx)
  const prefix = (preStart > 0 ? '…' : '') + a.slice(preStart, p)
  const suffix = a.slice(a.length - s, sufEnd) + (sufEnd < a.length ? '…' : '')
  return {
    prefix,
    suffix,
    removed: a.slice(p, a.length - s) || T('drift.empty'),
    added: b.slice(p, b.length - s) || T('drift.empty'),
  }
}

function renderReconsent(drift) {
  state.driftPending = drift
  const box = $('reconsentCard')
  const list = $('reconsentDiff')
  list.innerHTML = ''
  for (const d of drift.diff || []) {
    const li = el('li', '')
    li.appendChild(el('code', 'diff-path', d.path))
    const { prefix, suffix, removed, added } = elidedChange(d.before, d.after)
    const beforeLine = el('div', 'diff-line diff-before')
    beforeLine.appendChild(el('span', 'diff-tag', T('drift.before')))
    beforeLine.appendChild(el('span', 'diff-ctx', prefix))
    beforeLine.appendChild(el('del', '', removed))
    beforeLine.appendChild(el('span', 'diff-ctx', suffix))
    const afterLine = el('div', 'diff-line diff-after')
    afterLine.appendChild(el('span', 'diff-tag', T('drift.after')))
    afterLine.appendChild(el('span', 'diff-ctx', prefix))
    afterLine.appendChild(el('ins', '', added))
    afterLine.appendChild(el('span', 'diff-ctx', suffix))
    li.append(beforeLine, afterLine)
    li.title = `${d.before} → ${d.after}`
    list.appendChild(li)
  }
  box.hidden = false
}

async function runDriftDemo() {
  if (state.busy) return
  const ok = await confirmWrite({
    title: T('security.drift'),
    sub: T('drift.intro'),
    actionName: 'integrity_drift',
    args: { site: 'pharmacy', confirmed: true },
  })
  if (!ok) {
    addMessage('system', T('write.pickupCancelled'))
    return
  }
  setBusy(true)
  try {
    addMessage('system', T('drift.intro'))
    const r = await api('/api/integrity/drift', { confirmed: true, site: 'pharmacy', sessionId: state.sessionId })
    if (!r.json?.ok) {
      addMessage('error', T('tamper.notBlocked'))
      return
    }
    addMessage(
      'error',
      T('tamper.blocked', {
        artifact: r.json.artifact,
        expected: String(r.json.pinned || '').slice(0, 12),
        actual: String(r.json.afterSha || '').slice(0, 12),
        audit: r.json.auditSeq,
      }),
    )
    renderReconsent(r.json)
    await refreshAll()
  } finally {
    setBusy(false)
  }
}

async function approveDriftNow() {
  if (state.busy) return
  setBusy(true)
  try {
    const r = await api('/api/integrity/drift/approve', { confirmed: true, sessionId: state.sessionId })
    if (r.json?.ok) {
      addMessage('system', T('drift.approved'))
      $('reconsentCard').hidden = true
      state.driftPending = null
    } else {
      addMessage('error', T('integrity.failed'))
    }
    await refreshAll()
  } finally {
    setBusy(false)
  }
}

async function keepBlockingDrift() {
  if (state.busy) return
  setBusy(true)
  try {
    const r = await api('/api/integrity/drift/restore', { sessionId: state.sessionId })
    if (r.json?.ok) {
      addMessage('system', T('drift.restored'))
      $('reconsentCard').hidden = true
      state.driftPending = null
    } else {
      addMessage('error', T('integrity.failed'))
    }
    await refreshAll()
  } finally {
    setBusy(false)
  }
}

async function runInjectionDemo() {
  if (state.busy) return
  setBusy(true)
  try {
    addMessage('system', T('injection.intro'))
    const j = await careRuntime.simulateInjection({ sessionId: state.sessionId, lang: state.lang })
    if (j.hiddenInstruction) addMessage('system', T('injection.hidden', { text: j.hiddenInstruction }))
    if (j.blocked) {
      addMessage(
        'error',
        T('injection.blocked', {
          denied: (j.denied || []).join(', '),
          allowed: (j.allowedFields || []).join(', '),
          audit: j.auditSeq,
        }),
      )
    } else {
      addMessage('error', T('injection.notBlocked'))
    }
    await refreshAll()
  } finally {
    setBusy(false)
  }
}

// ---------------------------------------------------------------------------
// wiring
// ---------------------------------------------------------------------------
async function initSession() {
  let id = null
  try {
    id = sessionStorage.getItem('careRelay.sessionId')
  } catch {
    /* ignore */
  }
  if (!id) {
    id = (crypto.randomUUID && crypto.randomUUID()) || `s_${Date.now()}_${Math.random().toString(36).slice(2)}`
    try {
      sessionStorage.setItem('careRelay.sessionId', id)
    } catch {
      /* ignore */
    }
  }
  state.sessionId = id
}

$('btnPharmacy').addEventListener('click', () => pharmacyInteraction())
$('btnClinic').addEventListener('click', () => clinicCheck())
$('btnRefill').addEventListener('click', () => refillSlots())
$('btnNote').addEventListener('click', () => noteDraft())
$('btnVerifyIntegrity').addEventListener('click', () => verifyIntegrityNow(true))
$('btnTamper').addEventListener('click', () => runTamperSimulation())
$('btnDrift').addEventListener('click', () => runDriftDemo())
$('driftApprove').addEventListener('click', () => approveDriftNow())
$('driftKeep').addEventListener('click', () => keepBlockingDrift())
$('btnInjection').addEventListener('click', () => runInjectionDemo())
for (const b of document.querySelectorAll('[data-lang-btn]')) {
  b.addEventListener('click', () => setLang(b.getAttribute('data-lang-btn')))
}
$('chatForm').addEventListener('submit', (e) => {
  e.preventDefault()
  const text = $('chatInput').value
  $('chatInput').value = ''
  handleFreeText(text)
})
$('resetSession').addEventListener('click', async () => {
  const old = state.sessionId
  await api('/api/session/reset', { sessionId: old })
  try {
    sessionStorage.removeItem('careRelay.sessionId')
  } catch {
    /* ignore */
  }
  await initSession()
  state.lastFacts = null
  state.lastHop = null
  $('chat').innerHTML = ''
  addMessage('system', T('chat.resetDone'))
  $('integrityNote').hidden = true
  $('reconsentCard').hidden = true
  state.driftPending = null
  await refreshAll()
})

async function main() {
  initLang()
  applyLanguage()
  await initSession()
  loadByok()
  // The browser runtime is what executes hops (see ./runtime/care-runtime.js).
  window.careRelayRuntime = careRuntime
  document.body.dataset.runtime = 'browser'
  const linksRes = await api('/links.json')
  state.links = linksRes.json
  renderIntegrity()
  await refreshAll()
}
main()
