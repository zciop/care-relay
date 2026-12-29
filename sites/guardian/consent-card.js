/**
 * <care-consent-card> — a reusable consent card for the Open Agentic Web
 * (Cognizant Open Agentic Web Challenge · MVP Profile 0.3).
 *
 * Why it exists
 *   MVP Profile 0.3 says: "Before an unauthorized third-party contact, the consent
 *   mechanism MUST identify the destination origin and the nature of the intended
 *   request", "A remembered approval is scoped to the destination origin for the
 *   current session", and private-context fields (sly_data) are deny-by-default.
 *   This component is the visible half of that contract: it shows the guardian
 *   exactly which origin, for what purpose, what will be sent and what will be read —
 *   then returns allow-once / allow-session / deny.
 *
 * Usage
 *   <care-consent-card
 *       origin="sunshine-pharmacy.example"
 *       label="햇살약국 · Care Pharmacy"
 *       purpose="복약 상호작용 확인"
 *       request="이부프로펜 200mg이 새로 처방됐어요. 현재 먹는 약(암로디핀 5mg, 메트포르민 500mg)과 함께 먹어도 되는지 확인해 주세요."
 *       reads='[{"label":"지금 먹는 약","value":"암로디핀 5mg · 메트포르민 500mg · 이부프로펜 200mg"}]'
 *       private-fields='["보호자 연락처","집 주소","주민등록번호"]'
 *       lang="ko"
 *   ></care-consent-card>
 *
 * Consent Card JSON (v3)
 *   Set the `card` property (or a JSON `card` attribute) to the minimal Consent
 *   Card JSON from shared/card-json.mjs. When present it wins over the loose
 *   attributes, and the decision event carries `cardId` and `hash` — the same
 *   hash that travels in the signed receipt's `ch` claim.
 *
 * Events
 *   care-consent-decision  → detail: { decision: 'allow-once' | 'allow-session' | 'deny', origin, label, cardId, hash, card }
 *
 * Reads attribute JSON failures safely (falls back to empty arrays).
 * No dependencies, no build step. Works from file:// as well as HTTPS.
 */

const TEXT = {
  ko: {
    kicker: '다른 사이트와 연결하려고 해요',
    destination: '연결 대상',
    purpose: '목적',
    requestTitle: '보낼 요청 내용',
    readsTitle: '이 사이트가 읽는 정보',
    readsHint: '(승인한 항목만)',
    privateTitle: '공유하지 않는 정보',
    privateDefault: ['보호자 연락처', '집 주소', '주민등록번호', '비밀번호 · 결제 정보'],
    note: '승인은 <strong>이 대화(세션) 동안만</strong> 기억돼요. 다른 사이트로 이동하면 다시 여쭤봐요.',
    allowOnce: '이번 한 번만 허용',
    allowSession: '이 대화에서는 허용',
    deny: '거절',
    close: '닫기',
    more: '전체 보기',
    less: '접기',
    titleLabel: (label) => `${label}에 요청을 보낼까요?`,
    titleOrigin: (origin) => `${origin}에 요청을 보낼까요?`,
    noReads: '읽는 항목이 없어요.',
    purposeBound: (n) => `목적 고정 · 이 사이트가 다시 위임해도 이 ${n}개 항목만(⊆)`,
    diffSummary: (nw, kn, nv) => `이번에 새로 공유 ${nw} · 이미 공유함 ${kn} · 절대 안 보냄 ${nv}`,
    diffNew: '새로 공유',
    diffKnown: '이미 공유',
    lastRuleTooMuch: (n) => `지난번 거절 이유: 정보가 너무 많음 → 이번에는 ${n}개 항목만 보내요.`,
  },
  en: {
    kicker: 'About to connect to another site',
    destination: 'Destination',
    purpose: 'Purpose',
    requestTitle: 'Request to be sent',
    readsTitle: 'What this site will read',
    readsHint: '(only the fields listed)',
    privateTitle: 'Not shared',
    privateDefault: ['Guardian contact', 'Home address', 'Resident ID', 'Passwords · payment details'],
    note: 'Your approval is remembered <strong>for this conversation (session) only</strong>. Moving to another site asks again.',
    allowOnce: 'Allow once',
    allowSession: 'Allow for this chat',
    deny: 'Deny',
    close: 'Close',
    more: 'Show full text',
    less: 'Collapse',
    titleLabel: (label) => `Send a request to ${label}?`,
    titleOrigin: (origin) => `Send a request to ${origin}?`,
    noReads: 'Nothing will be read.',
    purposeBound: (n) => `Purpose-bound · if this site re-delegates: only ${n} field${Number(n) === 1 ? '' : 's'} (⊆)`,
    diffSummary: (nw, kn, nv) => `New this time: ${nw} · Already shared with this site: ${kn} · Never shared: ${nv}`,
    diffNew: 'New',
    diffKnown: 'Already shared',
    lastRuleTooMuch: (n) => `Last time you said: too much information → sending ${n} field${Number(n) === 1 ? '' : 's'} only.`,
  },
}

const STYLE = `
  :host { position: fixed; inset: 0; z-index: 9000; display: block; pointer-events: none; }
  :host([hidden]) { display: none; }
  .overlay {
    position: absolute; inset: 0; background: rgba(16, 26, 24, 0.52);
    display: flex; align-items: flex-end; justify-content: center; pointer-events: auto;
    animation: fade .18s ease-out; font-family: -apple-system, BlinkMacSystemFont, 'Apple SD Gothic Neo', 'Pretendard', 'Noto Sans KR', sans-serif;
  }
  @keyframes fade { from { opacity: 0 } to { opacity: 1 } }
  @keyframes rise { from { transform: translateY(18px); opacity: .6 } to { transform: none; opacity: 1 } }
  .card {
    width: 100%; max-width: 460px; max-height: 92vh; overflow-y: auto;
    background: #fbf8f1; color: #14231f; border-radius: 22px 22px 0 0;
    border: 1px solid #dfd7c6; border-bottom: 0;
    padding: 18px 20px calc(20px + env(safe-area-inset-bottom));
    box-shadow: 0 -18px 50px rgba(10, 24, 20, .28); animation: rise .22s ease-out;
  }
  @media (min-width: 560px) {
    .overlay { align-items: center; }
    .card { border-radius: 22px; border-bottom: 1px solid #dfd7c6; }
  }
  .top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .kicker { font-size: 12px; font-weight: 800; letter-spacing: .04em; color: #4c6a5f; display: flex; align-items: center; gap: 6px; }
  .globe { font-size: 15px; }
  .close { border: 1px solid #cfc6b2; background: #fffdf8; border-radius: 999px; width: 36px; height: 36px; font-size: 18px; line-height: 1; cursor: pointer; color: #14231f; }
  .title { font-size: 24px; line-height: 1.25; letter-spacing: -0.02em; margin: 10px 0 12px; font-weight: 800; }
  .origin-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .origin-label { font-size: 11px; font-weight: 800; color: #6a7a73; letter-spacing: .04em; text-transform: uppercase; }
  code.origin { font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 13px; font-weight: 700; background: #14231f; color: #f2efe6; border-radius: 8px; padding: 4px 8px; word-break: break-all; }
  .purpose { margin: 10px 0 0; font-size: 15px; }
  .purpose-label { display: inline-block; font-size: 11px; font-weight: 800; color: #1f6f5c; background: #dcefe6; border-radius: 999px; padding: 3px 9px; margin-right: 8px; letter-spacing: .03em; }
  .delegation { margin: 8px 0 0; font-size: 12px; font-weight: 700; color: #27466f; background: #e9eef6; border: 1px solid #cdd7e6; border-radius: 9px; padding: 6px 10px; }
  .delegation[hidden] { display: none; }
  .diff-summary { margin: 0 0 8px; font-size: 12px; font-weight: 800; color: #33473f; background: #f4efe4; border: 1px solid #dfd7c6; border-radius: 9px; padding: 6px 10px; }
  .diff-summary[hidden] { display: none; }
  .read-chip { justify-self: start; font-size: 10.5px; font-weight: 800; border-radius: 999px; padding: 1px 8px; margin-top: 2px; }
  .read-chip.new { background: #dcefe6; color: #1f6f5c; }
  .read-chip.known { background: #e5e5e2; color: #5d6e66; }
  .rule-note { margin: 12px 0 0; font-size: 12.5px; font-weight: 800; color: #6c4a16; background: #f6e8cf; border: 1px solid #e7d1a6; border-radius: 9px; padding: 7px 10px; }
  .rule-note[hidden] { display: none; }
  .block { margin-top: 16px; border-top: 1px dashed #d8cfbc; padding-top: 12px; }
  .block-title { font-size: 12px; font-weight: 800; color: #5d6e66; letter-spacing: .03em; margin-bottom: 8px; }
  .block-hint { font-weight: 600; color: #8a9791; }
  blockquote.request { margin: 0; background: #fff; border: 1px solid #dfd7c6; border-left: 4px solid #1f6f5c; border-radius: 10px; padding: 12px 14px; font-size: 14.5px; line-height: 1.5; }
  .more { margin-top: 6px; border: 0; background: none; color: #1f6f5c; font-weight: 700; font-size: 13px; cursor: pointer; padding: 4px 0; text-decoration: underline; }
  ul.reads { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
  ul.reads li { background: #fff; border: 1px solid #dfd7c6; border-radius: 10px; padding: 10px 12px; display: grid; gap: 2px; }
  .read-label { font-size: 12px; font-weight: 800; color: #33473f; }
  .read-value { font-size: 14px; color: #14231f; }
  .empty { font-size: 13px; color: #7a8a83; }
  .private { display: flex; flex-wrap: wrap; gap: 6px; }
  .private span { font-size: 12px; font-weight: 700; color: #6c4a16; background: #f6e8cf; border: 1px solid #e7d1a6; border-radius: 999px; padding: 4px 10px; }
  .note { font-size: 12.5px; color: #5d6e66; margin: 16px 0 0; line-height: 1.5; }
  .actions { display: grid; gap: 8px; margin-top: 14px; }
  .btn { width: 100%; min-height: 50px; border-radius: 14px; font-size: 15px; font-weight: 800; cursor: pointer; border: 1px solid transparent; font-family: inherit; }
  .btn.primary { background: #14231f; color: #f6f2e7; }
  .btn.secondary { background: #fffdf8; color: #14231f; border-color: #143a30; }
  .btn.ghost { background: transparent; color: #5d6e66; border-color: transparent; min-height: 42px; }
`

const template = document.createElement('template')
template.innerHTML = `<style>${STYLE}</style>
  <div class="overlay" part="overlay">
    <section class="card" role="dialog" aria-modal="true" aria-labelledby="cc-title" part="card">
      <div class="top">
        <div class="kicker"><span class="globe" aria-hidden="true">◎</span><span class="kicker-text"></span></div>
        <button class="close" type="button" data-act="deny" aria-label="Close">×</button>
      </div>
      <h2 id="cc-title" class="title"></h2>
      <div class="origin-row">
        <span class="origin-label"></span>
        <code class="origin"></code>
      </div>
      <p class="purpose"><span class="purpose-label"></span><span class="purpose-text"></span></p>
      <p class="delegation" hidden><span aria-hidden="true">🛡</span> <span class="delegation-text"></span></p>

      <div class="block">
        <div class="block-title request-title"></div>
        <blockquote class="request"></blockquote>
        <button class="more" type="button" data-act="more" hidden></button>
      </div>

      <div class="block reads-block">
        <div class="block-title reads-title"></div>
        <div class="diff-summary" hidden></div>
        <ul class="reads"></ul>
      </div>

      <div class="block">
        <div class="block-title private-title"></div>
        <div class="private"></div>
      </div>

      <p class="note"></p>
      <div class="rule-note" hidden></div>

      <div class="actions">
        <button class="btn primary" type="button" data-act="allow-once"></button>
        <button class="btn secondary" type="button" data-act="allow-session"></button>
        <button class="btn ghost" type="button" data-act="deny"></button>
      </div>
    </section>
  </div>`

/* Classic script on purpose: works from file:// without a server or a build step.
   Importing it as a module (`import './consent-card.js'`) has the same effect: the
   element registers itself. */
class CareConsentCard extends HTMLElement {
  static get observedAttributes() {
    return ['origin', 'label', 'purpose', 'request', 'reads', 'private-fields', 'lang', 'diff', 'delegation', 'last-rule', 'field-count', 'card']
  }

  constructor() {
    super()
    this.attachShadow({ mode: 'open' })
    this.shadowRoot.appendChild(template.content.cloneNode(true))
    this._expanded = false
    this._card = null
    this.shadowRoot.addEventListener('click', (e) => this._onClick(e))
  }

  /** Consent Card JSON object (shared/card-json.mjs). Null when not set. */
  get card() {
    if (this._card) return this._card
    const raw = this.getAttribute('card')
    if (!raw) return null
    try {
      return JSON.parse(raw)
    } catch {
      return null
    }
  }

  set card(obj) {
    this._card = obj && typeof obj === 'object' ? obj : null
    if (this._card) {
      try {
        this.setAttribute('card', JSON.stringify(this._card))
      } catch {
        /* ignore */
      }
    } else {
      this.removeAttribute('card')
    }
    if (this.isConnected) this._render()
  }

  _cardFromAttr() {
    if (this._card) return this._card
    const raw = this.getAttribute('card')
    if (!raw) return null
    try {
      const parsed = JSON.parse(raw)
      return parsed && typeof parsed === 'object' ? parsed : null
    } catch {
      return null
    }
  }

  connectedCallback() {
    if (!this.hasAttribute('hidden')) this._render()
  }

  attributeChangedCallback() {
    if (this.isConnected) this._render()
  }

  _t(key, ...args) {
    const lang = this.getAttribute('lang') === 'en' ? 'en' : 'ko'
    const v = TEXT[lang][key]
    return typeof v === 'function' ? v(...args) : v
  }

  _jsonAttr(name, fallback) {
    try {
      const raw = this.getAttribute(name)
      if (!raw) return fallback
      const parsed = JSON.parse(raw)
      return Array.isArray(parsed) ? parsed : fallback
    } catch {
      return fallback
    }
  }

  _render() {
    const root = this.shadowRoot
    const q = (sel) => root.querySelector(sel)

    // v3 · the minimal Consent Card JSON wins when present.
    const card = this._cardFromAttr()
    const origin = (card && card.destination && (card.destination.origin || card.destination.host)) || this.getAttribute('origin') || 'peer.example'
    const label = this.getAttribute('label') || (card && card.destination && card.destination.host) || origin
    const purpose = (card && card.purpose) || this.getAttribute('purpose') || ''
    const request = (card && card.request && card.request.text) || this.getAttribute('request') || ''
    let reads = this._jsonAttr('reads', [])
    if (Array.isArray(reads) && reads.length && card && Array.isArray(card.fields) && card.fields.length) {
      const keys = new Set(card.fields.map((f) => f.key))
      reads = reads.filter((r) => !r.key || keys.has(r.key))
    }
    if ((!reads || reads.length === 0) && card && Array.isArray(card.fields) && card.fields.length) {
      reads = card.fields.map((f) => ({ label: f.label || f.key, value: f.key }))
    }
    const priv =
      card && Array.isArray(card.never_shared) && card.never_shared.length
        ? card.never_shared
        : this._jsonAttr('private-fields', this._t('privateDefault'))

    q('.kicker-text').textContent = this._t('kicker')
    q('.title').textContent = this._t('titleLabel', label)
    q('.origin-label').textContent = this._t('destination')
    q('.origin').textContent = origin
    q('.purpose-label').textContent = this._t('purpose')
    q('.purpose-text').textContent = purpose
    q('.request-title').textContent = this._t('requestTitle')

    // F1 · purpose-bound delegation line (shield badge)
    const delegationRaw = this.getAttribute('delegation')
    const delegationEl = q('.delegation')
    if (delegationRaw) {
      let n = Number(delegationRaw)
      try {
        const parsed = JSON.parse(delegationRaw)
        if (Array.isArray(parsed)) n = parsed.length
      } catch {
        /* plain number */
      }
      delegationEl.hidden = false
      q('.delegation-text').textContent = this._t('purposeBound', Number.isFinite(n) ? n : reads.length)
    } else {
      delegationEl.hidden = true
    }

    // F2 · consent diff: new this time / already shared with this site / never shared
    let diff = null
    try {
      const raw = this.getAttribute('diff')
      if (raw) diff = JSON.parse(raw)
    } catch {
      diff = null
    }
    const diffEl = q('.diff-summary')
    if (diff && diff.summary) {
      diffEl.hidden = false
      diffEl.textContent = this._t('diffSummary', diff.summary.new ?? 0, diff.summary.alreadyShared ?? 0, diff.summary.neverShared ?? 0)
    } else {
      diffEl.hidden = true
    }

    // F3 · a remembered rejection reason changes this card
    const lastRule = this.getAttribute('last-rule') || (card && card.last_rule && card.last_rule.reason) || ''
    const ruleEl = q('.rule-note')
    if (lastRule === 'too_much_info') {
      ruleEl.hidden = false
      ruleEl.textContent = this._t(
        'lastRuleTooMuch',
        this.getAttribute('field-count') || (card && card.fields && card.fields.length) || reads.length,
      )
    } else {
      ruleEl.hidden = true
    }

    const LIMIT = 140
    const reqEl = q('blockquote.request')
    const moreBtn = q('.more')
    if (!this._expanded && request.length > LIMIT) {
      reqEl.textContent = request.slice(0, LIMIT) + '…'
      moreBtn.hidden = false
      moreBtn.textContent = this._t('more')
    } else {
      reqEl.textContent = request
      moreBtn.hidden = request.length <= LIMIT
      moreBtn.textContent = this._t('less')
    }

    q('.reads-title').textContent = this._t('readsTitle') + ' ' + this._t('readsHint')
    const readsEl = q('ul.reads')
    readsEl.innerHTML = ''
    if (reads.length === 0) {
      const li = document.createElement('li')
      li.className = 'empty'
      li.textContent = this._t('noReads')
      readsEl.appendChild(li)
    } else {
      for (const r of reads) {
        const li = document.createElement('li')
        const l = document.createElement('span')
        l.className = 'read-label'
        l.textContent = r.label ?? ''
        const v = document.createElement('span')
        v.className = 'read-value'
        v.textContent = r.value ?? ''
        li.append(l, v)
        if (r.chip === 'new' || r.chip === 'known') {
          const c = document.createElement('span')
          c.className = `read-chip ${r.chip}`
          c.textContent = this._t(r.chip === 'new' ? 'diffNew' : 'diffKnown')
          li.append(c)
        }
        readsEl.appendChild(li)
      }
    }

    q('.private-title').textContent = this._t('privateTitle')
    const privEl = q('.private')
    privEl.innerHTML = ''
    const privList = diff && Array.isArray(diff.neverSharedFields) && diff.neverSharedFields.length ? diff.neverSharedFields : priv
    for (const p of privList) {
      const s = document.createElement('span')
      s.textContent = p
      privEl.appendChild(s)
    }

    q('.note').innerHTML = this._t('note')
    q('[data-act="allow-once"]').textContent = this._t('allowOnce')
    q('[data-act="allow-session"]').textContent = this._t('allowSession')
    q('[data-act="deny"]').textContent = this._t('deny')
    q('.close').setAttribute('aria-label', this._t('close'))
  }

  _onClick(e) {
    const btn = e.target.closest('[data-act]')
    if (!btn) return
    const act = btn.getAttribute('data-act')
    if (act === 'more') {
      this._expanded = !this._expanded
      this._render()
      return
    }
    const decision = act === 'allow-once' || act === 'allow-session' ? act : 'deny'
    const card = this._cardFromAttr()
    this.hidden = true
    this.dispatchEvent(
      new CustomEvent('care-consent-decision', {
        detail: {
          decision,
          origin: this.getAttribute('origin'),
          label: this.getAttribute('label'),
          cardId: card ? card.id : null,
          hash: card ? card.hash : null,
          card: card || null,
        },
        bubbles: true,
        composed: true,
      }),
    )
  }
}

if (!customElements.get('care-consent-card')) {
  customElements.define('care-consent-card', CareConsentCard)
}
