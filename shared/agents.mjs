// 돌봄 릴레이 (Care Relay) — deterministic agent brains for the three sites.
//
// The peer networks (care_pharmacy, care_clinic) and the guardian's own
// note_writer are evaluated with transparent rule-based logic so the relay
// works end-to-end without any LLM key. Peer replies are treated as data, never
// as instructions. A BYOK LLM can only rephrase the reply in the browser.
//
// Every function accepts an optional `lang` ('ko' default, or 'en' for the
// English demo). Korean behaviour and tests are unchanged.
import { NEXT_REFILL, PICKUP_SLOTS } from './data.mjs'

function nameOf(m) {
  return String(m?.name || '').trim()
}

function displayName(m, lang) {
  if (lang === 'en') return String(m?.nameEn || m?.name || '').trim()
  return nameOf(m)
}

// Synthetic interaction rules for the demo medication set.
const INTERACTION_RULES = [
  {
    pair: ['암로디핀', '이부프로펜'],
    pairEn: ['Amlodipine', 'Ibuprofen'],
    severity: 'caution',
    message:
      '이부프로펜은 혈압약(암로디핀)과 함께 쓰면 혈압이 오르거나 부종이 생길 수 있어요. 복용 전 약사에게 한 번 더 확인해 주세요.',
    messageEn:
      'Ibuprofen can raise blood pressure or cause swelling when taken with a blood-pressure medicine (amlodipine). Please double-check with the pharmacist before taking it.',
  },
]

/**
 * Check a medication list (and optionally a newly prescribed medicine) for
 * synthetic interaction findings.
 */
export function checkInteractions(meds = [], newMed = null, { lang = 'ko' } = {}) {
  const en = lang === 'en'
  const list = Array.isArray(meds) ? meds.filter((m) => m && nameOf(m)) : []
  const names = list.map(nameOf)
  const findings = []

  for (const rule of INTERACTION_RULES) {
    const [a, b] = rule.pair
    const hasA = names.includes(a)
    const hasB = names.includes(b)
    if (!hasA || !hasB) continue
    if (newMed && nameOf(newMed)) {
      const n = nameOf(newMed)
      if (n !== a && n !== b) continue // only pairs involving the new prescription
    }
    const finding = { pair: [a, b], severity: rule.severity, message: en ? rule.messageEn : rule.message }
    if (en) finding.pairEn = [...rule.pairEn]
    findings.push(finding)
  }

  let summary
  if (findings.length > 0) {
    if (en) {
      summary = `${findings.length} combination needs a pharmacist's check (${findings
        .map((f) => (f.pairEn || f.pair).join(' ↔ '))
        .join(', ')}). Please confirm with the pharmacist before taking it.`
    } else {
      summary = `확인이 필요한 조합이 ${findings.length}건 있어요(${findings.map((f) => f.pair.join(' ↔ ')).join(', ')}). 복용 전 약사에게 한 번 더 확인해 주세요.`
    }
  } else {
    summary = en
      ? 'No known interaction combination was found in the current list. Please confirm with the pharmacist before taking it.'
      : '현재 목록에서 알려진 상호작용 조합은 찾지 못했어요. 복용 전 약사에게 한 번 더 확인해 주세요.'
  }
  return { checked: names, findings, summary, synthetic: true, lang }
}

export function listPickupSlots() {
  return {
    nextRefillDate: NEXT_REFILL.date,
    nextRefillLabel: NEXT_REFILL.label,
    nextRefillLabelEn: NEXT_REFILL.labelEn,
    slots: PICKUP_SLOTS.map((s) => ({ ...s })),
    synthetic: true,
  }
}

export function requestPrescriberCheck({ meds = [], newMed = null, question = '', lang = 'ko' } = {}) {
  const en = lang === 'en'
  const n = newMed || (Array.isArray(meds) ? meds.find((m) => m?.newlyPrescribed) : null)
  const newName = n
    ? `${displayName(n, lang)} ${n.dose || ''}`.trim()
    : en
      ? 'the newly prescribed medicine'
      : '새로 처방된 약'
  const reply = en
    ? `Prescriber check: ${newName} is fine to take briefly, only when in pain. If it lasts more than 3 days, please come to the clinic for an in-person exam. (synthetic demo reply)`
    : `처방의 확인 결과: ${newName}은(는) 통증이 있을 때만 짧게 쓰는 것은 괜찮다고 해요. ` +
      '다만 3일 이상 이어지면 외래로 오셔서 진찰을 받아 주세요. (합성 데모 응답)'
  return {
    reply,
    prescriber: en ? 'Fictional prescriber' : '가상 처방의',
    question: String(question || '').slice(0, 300),
    synthetic: true,
    lang,
  }
}

const ACTION_ENDPOINTS = {
  pharmacy_check_interactions: '/api/check-interactions',
  pharmacy_list_pickup_slots: '/api/list-pickup-slots',
  clinic_request_prescriber_check: '/api/request-prescriber-check',
}

export { ACTION_ENDPOINTS }

/**
 * Run a peer network's front agent in the caller's runtime.
 *
 * @param {object} opts
 * @param {string} opts.networkName  e.g. 'care_pharmacy'
 * @param {string} opts.request      the request text shown on the consent card
 * @param {object} opts.context      filtered sly_data fields (meds / newMed …)
 * @param {(action: string, args: object) => Promise<object>} opts.callAction
 * @param {'ko'|'en'} [opts.lang]    reply language (default 'ko')
 */
export async function runPeerAgent({ networkName, network, request = '', context = {}, callAction, lang = 'ko' }) {
  const en = lang === 'en'
  const s = String(request || '')
  const actionsCalled = []
  const suffix = en ? ' (synthetic demo reply)' : ' (합성 데모 응답)'

  if (networkName === 'care_pharmacy') {
    const wantsPickup = /(조제|수령|픽업|받을\s*수|가능한\s*시간|언제|refill|pickup|pick[- ]?up|slot|available)/i.test(s)
    const wantsInteraction =
      /(상호작용|함께|같이|같은\s*약|먹어도|괜찮|interaction|together|newly|safe to take|side effect)/i.test(s)
    const doInteraction = wantsInteraction || (!wantsPickup && Array.isArray(context.meds))
    const doPickup = wantsPickup

    const parts = []
    const facts = {}
    if (doInteraction) {
      // v3: send only the fields that were approved on the card — a field
      // outside the receipt's `fld` list is refused by the peer (403).
      const interactionArgs = { lang }
      if ('meds' in context) interactionArgs.meds = context.meds || []
      if ('newMed' in context) interactionArgs.newMed = context.newMed || null
      const res = await callAction('pharmacy_check_interactions', interactionArgs)
      actionsCalled.push('check_interactions')
      facts.findings = res.findings || []
      facts.interactionSummary = res.summary || ''
      parts.push(res.summary)
    }
    if (doPickup) {
      const res = await callAction('pharmacy_list_pickup_slots', { lang })
      actionsCalled.push('list_pickup_slots')
      facts.nextRefillDate = res.nextRefillDate
      facts.nextRefillLabel = res.nextRefillLabel
      facts.nextRefillLabelEn = res.nextRefillLabelEn
      facts.slots = res.slots || []
      const refillLabel = en
        ? res.nextRefillLabelEn || res.nextRefillLabel || res.nextRefillDate
        : res.nextRefillLabel || res.nextRefillDate
      const slotLabels = (res.slots || []).map((x) => (en ? x.labelEn || x.label : x.label)).join(' · ')
      parts.push(
        en
          ? `The next refill date is ${refillLabel}, and the available pickup times are ${slotLabels}.`
          : `다음 조제일은 ${refillLabel}이고, 수령 가능한 시간은 ${slotLabels}예요.`,
      )
    }
    return {
      reply: `${parts.join(' ')}${suffix}`.trim(),
      facts,
      actionsCalled,
      networkName,
      tool: network?.front ? network.front : networkName,
    }
  }

  if (networkName === 'care_clinic') {
    const clinicArgs = { question: s, lang }
    if ('meds' in context) clinicArgs.meds = context.meds || []
    if ('newMed' in context) clinicArgs.newMed = context.newMed || null
    const res = await callAction('clinic_request_prescriber_check', clinicArgs)
    actionsCalled.push('request_prescriber_check')
    return {
      reply: res.reply,
      facts: { prescriber: res.prescriber },
      actionsCalled,
      networkName,
    }
  }

  return {
    reply: en
      ? 'This site does not provide that network.'
      : '이 네트워크는 이 사이트에서 제공하지 않는 기능이에요.',
    facts: {},
    actionsCalled,
    networkName,
  }
}

/**
 * note_writer sub-agent — one short warm Korean message to the parent.
 * Max 2 sentences, 해요체, only the facts given.
 * A parallel English gloss (`textEn`) is returned for the English demo; the
 * message actually sent to the Korean parent stays Korean.
 */
export function runNoteWriter({
  parentLabel = '어머니',
  parentLabelEn = 'Mother',
  dateLabel = NEXT_REFILL.label,
  dateLabelEn = NEXT_REFILL.labelEn,
  slotLabel = '목요일 오전 10시',
  slotLabelEn = 'Thursday 10:00 AM',
  pharmacyName = '햇살약국',
  pharmacyNameEn = 'Sunshine Pharmacy',
  facts = '',
} = {}) {
  let text
  let textEn
  if (facts) {
    const clean = String(facts).replace(/\s+/g, ' ').trim().slice(0, 120)
    text = `${parentLabel}, ${clean}에 대해 여쭤보려고 해요. 제가 시간 맞춰서 다시 알려드릴게요.`
    textEn = `${parentLabelEn}, I wanted to check with you about ${clean}. I'll let you know at the right time.`
  } else {
    text = `${parentLabel}, ${dateLabel} ${slotLabel}에 ${pharmacyName}에서 약 받으실 수 있어요. 제가 시간 맞춰서 다시 알려드릴게요.`
    textEn = `${parentLabelEn}, you can pick up your medicine at ${pharmacyNameEn} on ${dateLabelEn} at ${slotLabelEn}. I'll remind you at the right time.`
  }
  const sentences = text.split('.').map((x) => x.trim()).filter(Boolean)
  if (sentences.length > 2) text = sentences.slice(0, 2).join('. ') + '.'
  const sentencesEn = textEn.split('.').map((x) => x.trim()).filter(Boolean)
  if (sentencesEn.length > 2) textEn = sentencesEn.slice(0, 2).join('. ') + '.'
  return {
    text,
    sentences: text.split('.').map((x) => x.trim()).filter(Boolean).length,
    textEn,
    sentencesEn: textEn.split('.').map((x) => x.trim()).filter(Boolean).length,
  }
}
