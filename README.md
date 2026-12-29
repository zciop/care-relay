# 돌봄 릴레이 (Care Relay) — three agentic sites, one consent card at a time

> **The first 10 seconds (plain English):** Care Relay is three websites that hand a family's care question from one to the next, like a relay runner passing a baton. **The baton never moves until the family says yes** — on a card that shows exactly where it goes, why, what is sent, and what is never shared.
>
> Three small sites — a **pharmacy**, a **neighbourhood clinic** and a **guardian dashboard** — each published as an agentic website per Open Agentic Web **MVP Profile 0.3**. The guardian dashboard runs the agent network **in the browser** (`sites/guardian/runtime/care-runtime.js`): it loads each partner's published manifest and network by URL, verifies their SHA-256 pins (fail-closed), calls the partner's own actions, and asks on a per-hop consent card before any third-party contact. All people, drugs and dates are **synthetic**.

**Cognizant · Open Agentic Web Challenge** · Deadline **2027-01-12 01:00 KST** (2027-01-11 16:00 UTC)
**Conformance target:** Open Agentic Web **MVP Profile 0.3** (18 Nov 2026, Cognizant AI Lab)
**License:** [MIT](./LICENSE)

**Status — honest, as of 2026-12-26 (not a deployment yet)**

| Item | Status |
|---|---|
| Automated tests | ✅ **79/79** `node --test tests/*.test.mjs` (61 v2 + 18 new v3 receipt / drift / card-JSON tests in `tests/receipt.test.mjs`) |
| v3 · Peer-Enforced Consent Receipt | ✅ implemented + tested — guardian mints an Ed25519-signed receipt at `/api/consent/authorize`; the pharmacy and clinic **verify it at their own door** (`server/receipt-verify.mjs`) and refuse with 403/409 otherwise |
| Browser runtime `sites/guardian/runtime/care-runtime.js` | ✅ added; the dashboard imports it and **hops run in the browser** (also exercised end-to-end in headless Chromium) |
| Flow: Delegation Firewall · Consent Diff · rejection reason chips | ✅ implemented (F1/F2/F3 below) + tested |
| Production origin config (`SITE_ROLE` · `PORT` · `PUBLIC_*_ORIGIN` · `PEER_TIMEOUT_MS`) | ✅ implemented + tested; **local `http://127.0.0.1` default preserved** |
| Live HTTPS URL (3 independent origins) | ⛔ **not deployed yet** — committed JSON still uses the `https://sunshine-pharmacy.example` / `https://green-clinic.example` placeholders (`npm run build:networks` re-pins after setting the real origins) |
| Demo video (< 2:00, own voice) | ⛔ **not recorded yet** — 95-second English script is in [`video-script-en.md`](./video-script-en.md) |
| Post-deploy E2E numbers | ⏳ pending deployment — no number is invented here |

```bash
npm start                # guardian :8083 · pharmacy :8084 · clinic :8085
# open http://127.0.0.1:8083/   (guardian dashboard — consent-card flow, hops run in the browser)
npm run build:networks   # validate all three sites + write .well-known/agentic-web.json + integrity pins
npm run build:runtime    # copy shared/*.mjs → sites/guardian/runtime/lib (also run by build:networks)
npm test                 # 61 tests: policy, consent, sly_data, audit chain, integrity, injection, i18n, agents,
                         #          browser runtime, Delegation Firewall, Consent Diff, rejection rules, prod env, 3-server E2E
```

No dependencies, no API key needed: `npm install` is not even required (Node 22+ only, tested on Node 24).

---

## v3 — The receipt the other site checks

> **Try it (10 seconds):** with `npm start` running, call the pharmacy **without** a receipt:
>
> ```bash
> curl -i -X POST http://127.0.0.1:8084/api/check-interactions \
>   -H 'content-type: application/json' -d '{"meds":[]}'
> # → HTTP/1.1 403 ... {"ok":false,"error":"consent_receipt_required"}
> ```
>
> The same button on the pharmacy page ("영수증 없이 직접 호출해 보기 (문 앞 확인)" / "Call directly without a receipt") shows the 403 in the page. After a normal approval in the guardian dashboard, `GET http://127.0.0.1:8084/api/receipt-log` shows the accepted line with `fields ["meds"]`.

What v3 adds (all in this repo, zero new dependencies):

1. **Signed, single-use, field-bound consent receipts.**
   When the browser runtime calls `POST /api/consent/authorize` with the request sentence, the guardian mints **one** receipt — `x-care-consent: ccr1.<claims>.<signature>` — signed with **Ed25519** (`server/receipt-keys.mjs`). Claims: `iss`, `aud` (destination origin), `net` (peer network), `pur` (purpose), `req` (SHA-256 of the request sentence shown on the card), `fld` (approved fields, sorted), `sc` (`once` | `session`), `ch` (hash of the Consent Card JSON), `sid` (SHA-256 of the session id — the raw session never leaves), `iat`, `exp`.
   The public key is published at `GET /.well-known/consent-receipt-key.json`; the revocation list (hashes only) at `GET /.well-known/consent-revocation.json`.
2. **The peer verifies at its own door** (`server/receipt-verify.mjs`):

   | Condition | Response |
   |---|---|
   | no `x-care-consent` header | `403 consent_receipt_required` |
   | malformed / unknown key / bad signature | `401 invalid_consent_receipt` |
   | `exp` passed | `403 receipt_expired` |
   | `aud` ≠ this peer | `403 receipt_audience_mismatch` |
   | `net` / `pur` mismatch | `403 receipt_purpose_mismatch` |
   | `req` ≠ SHA-256 of the request/question | `403 receipt_claim_mismatch` |
   | revoked session ("Don't send to this site") | `403 receipt_revoked` |
   | `once` receipt reused (`jti`) | `409 receipt_replayed` |
   | body data key outside `fld` (e.g. `newMed` when the card had only `meds`) | `403 receipt_field_violation` |

   Every decision lands in the peer's receipt log (`GET /api/receipt-log`, last 20).
3. **Your "no" becomes a rule the peer enforces.** "Too much information" narrows the next card (2 → 1 field); the narrowed list is all the receipt carries, so the peer refuses a body with `newMed` (`receipt_field_violation`). "Don't send to this site" revokes the session's receipts.
4. **Consent Card minimal JSON (14 required fields)** — `shared/card-json.mjs` builds `{ v, id, session, created_at, destination, purpose, request, fields, never_shared, diff, scope, revoked, hash, audit_chain, … }`; `hash = sha256:` + `sorted-keys-json-v1` of the card (not full RFC 8785 JCS — keys are sorted, numbers/unicode are not normalised). The receipt's `ch` claim equals the card's `hash`. `<care-consent-card>` accepts the card object (`card` property / attribute) and emits `cardId` + `hash` in `care-consent-decision`.
5. **Real on-disk drift → semantic diff → re-consent card.** `POST /api/integrity/drift {confirmed:true}` backs up and really rewrites one field of `sites/pharmacy/agent-manifest.json` on disk (`networks[0].description` + append) and leaves the pin stale → every verifier blocks with `integrity_mismatch`. The dashboard shows what changed (`before → after`) and asks again: **Approve new version** (`POST /api/integrity/drift/approve`, re-pins only that file, audit `reconsent_approved`) or **Keep blocking** (`POST /api/integrity/drift/restore`, restores the backup, audit `reconsent_kept_blocking`). `GET /api/integrity/drift` shows a pending drift; a second drift while one is pending returns `409 drift_already_pending`. Recovery without the UI: `curl -X POST http://127.0.0.1:8083/api/integrity/drift/restore`.
6. **Reusable, MIT:** `server/receipt-verify.mjs` (peer middleware) + `shared/receipt.mjs` + `scripts/consent-probe.mjs`:

   ```bash
   # expect 403 consent_receipt_required
   node scripts/consent-probe.mjs http://127.0.0.1:8084
   # with a receipt from POST /api/consent/authorize → expect 200
   node scripts/consent-probe.mjs http://127.0.0.1:8084 /api/check-interactions --receipt ccr1.…
   ```

   Wiring in a peer (about 10 lines):

   ```js
   import { verifyPeerReceipt, createReceiptVerifier, createReceiptLog } from './server/receipt-verify.mjs'
   const log = createReceiptLog()
   const gate = await verifyPeerReceipt({ req, endpoint: 'check-interactions', body,
     expectedOrigin: MY_ORIGIN, network: 'care_pharmacy', allowedDataKeys: ['meds', 'newMed'],
     verifier: createReceiptVerifier({ guardianOrigin: GUARDIAN_ORIGIN }),
     revocations: async () => new Set(), receiptLog: log, now: () => new Date() })
   if (!gate.ok) return sendJson(res, gate.status, { ok: false, error: gate.error })
   ```

**Honest limits (v3)**
- The signature proves the **consent site** approved this hop; it is not "cryptographic proof that a person clicked". The click is enforced in the page with a same-origin check on `/api/consent/decide` and `/api/consent/authorize` (requests with a foreign `Origin` get `403 cross_origin_write_forbidden`; no Origin header = CLI/test is allowed).
- This is **not a replacement for OAuth** — it is the per-hop consent layer on top. Session receipts (`sc: "session"`) are reusable until `exp` (30 min) unless revoked; single-use applies to `once` receipts.
- Integrity pins are trust-on-first-use (a pin file, not PKI). A separately deployed peer fetches the guardian's key/revocation list by `iss` only if the issuer is in `ALLOWED_RECEIPT_ISSUERS` (default: `PUBLIC_GUARDIAN_ORIGIN`); if the key cannot be fetched it fails closed (`401`), and if the revocation list cannot be fetched an empty set is used (receipts are short-lived).

---

## 1. Why this idea (and why it fits the judging criteria)

The submitted gallery is crowded with developer-facing infrastructure. The 4 criteria are equally weighted —
**Technological Implementation / Design / Potential Impact / Quality of the Idea** — and *Design* asks for "a
finished product experience, not a tech demo". A consumer service with a genuinely careful consent UI is the rarest
thing in this field.

| Criterion | How Care Relay earns it |
|---|---|
| **Technological Implementation** | Real peer loading by URL: `agent-manifest.json` → `hocon` → `*.network.json` → schema validation → execution in the caller runtime. `allowed_peers` + closed `peer_policy`, per-hop consent grants (single-use or session+origin scoped), **private-context (`sly_data`) filtering deny-by-default**, same-origin write confirmation, request sanitisation, bounded fetch timeouts, fail-closed errors, **SHA-256 integrity pins for every manifest/network (tamper → fail-closed)**, a **prompt-injection / `sly_data` exfiltration demo**, and a **hash-chained audit log**. Three separately-served origins with CORS. |
| **Design** | The **consent card** is the product: destination origin, purpose, exact request text (140 chars + expand), the fields the partner will read, what is *not* shared — then *Allow once / Allow for this chat / Deny*. Per-hop consent, session memory by origin, no dark patterns, write confirmation modal, visible audit trail. |
| **Potential Impact** | A real, specific user: an adult child in Korea managing an ageing parent's medications across a pharmacy, a clinic and their own notes. "The pharmacy knows X, the clinic knows Y, nobody sees both" is exactly what cross-site agents can fix — with the guardian in control. |
| **Quality of the Idea** | Not "an agent that books things": a **relay of three independent sites where the human approves every hand-off**. The consent card is a reusable `<care-consent-card>` web component, MIT. |

---

## 2. What is in this repo

```
care-relay/
├── README.md
├── LICENSE                               ← MIT
├── package.json                          ← npm start / npm test / npm run build:networks
├── network.json / agent-manifest.json / links.json   ← original design drafts (reference)
├── consent-card/
│   ├── consent-card.js                   ← <care-consent-card> web component (shadow DOM, no deps)
│   └── index.html                        ← two-hop prototype demo
├── shared/                               ← policy + synthetic data + agent brains (server & tests)
│   ├── policy.mjs                        ← peer policy, network-name-from-URL, consent registry,
│   │                                        sly_data filtering, request sanitising, audit hash chain
│   ├── integrity.mjs                     ← WebCrypto SHA-256 pins, canonical JSON, verify helpers (0 deps)
│   ├── agents.mjs                        ← pharmacy/clinic peer agents, interaction rules, note_writer (KO/EN)
│   └── data.mjs                          ← synthetic care state, meds, pickup slots, site states (KO/EN)
├── server/
│   ├── index.mjs                         ← 3 site servers + consent-brokered relay (/api/relay/hop)
│   └── store.mjs                         ← care state, write actions, hash-chained audit store
├── sites/
│   ├── guardian/                         ← 보호자 대시보드 (caller site)
│   │   ├── index.html · app.js · i18n.js (KO/EN) · styles.css · consent-card.js (copy of the component)
│   │   ├── runtime/                      ← **browser runtime** (runs the agent network in the browser)
│   │   │   ├── care-runtime.js           ← hop: manifest → SHA-256 verify → network → SHA-256 verify → peer actions → audit
│   │   │   └── lib/                      ← byte-identical copies of shared/*.mjs (server-side-free, checked by tests)
│   │   ├── agent-manifest.json           ← allowed_peers · peer_policy · sly_data · integrity · actions · deployment.runtime
│   │   ├── care_relay.network.json       ← resolved network (care_companion + note_writer + site actions)
│   │   ├── integrity.json                ← SHA-256 pins for all 6 manifests / network files (build:networks)
│   │   ├── links.json · site-actions.js · bridge/action-bridge.html
│   │   └── .well-known/agentic-web.json
│   ├── pharmacy/                         ← 햇살약국 (peer, network care_pharmacy)
│   │   ├── index.html · agent-manifest.json · care_pharmacy.network.json · links.json
│   │   ├── site-actions.js · bridge/ · .well-known/
│   └── clinic/                           ← 푸른동네의원 (peer, network care_clinic)
│       ├── index.html · agent-manifest.json · care_clinic.network.json · links.json
│       ├── site-actions.js · bridge/ · .well-known/
├── scripts/build-networks.mjs            ← validates sites, writes .well-known/agentic-web.json + integrity pins
├── scripts/sync-runtime.mjs              ← copies shared/*.mjs → sites/guardian/runtime/lib
├── video-script-en.md                    ← 95-second English own-voice demo script (no AI narration)
└── tests/
    ├── policy.test.mjs · agents.test.mjs · relay.e2e.test.mjs · networks.test.mjs
    ├── integrity.test.mjs · security.e2e.test.mjs · i18n.test.mjs
    ├── runtime.test.mjs                  ← browser runtime runs a hop without /api/relay/hop; tamper · injection · serving
    ├── consent-firewall.test.mjs         ← F1 purpose/field binding · delegation scope attenuation · F2 diff · F3 rejection rules
    └── deploy-config.test.mjs            ← SITE_ROLE · PORT · PUBLIC_*_ORIGIN · PEER_TIMEOUT_MS (local default kept)
```

**How to run everything:** `npm start` → open **http://127.0.0.1:8083/**. The pharmacy site is at
`http://127.0.0.1:8084/care_pharmacy` and the clinic at `http://127.0.0.1:8085/care_clinic` (both are real pages
with their own manifest, network definition and same-origin actions).

---

## 3. The MVP Profile 0.3 in one page (what conformance requires)

Source: `docs/worldwide_agentic_web_mvp_spec.md` in the reference repo
(https://github.com/cognizant-ai-labs/agentic-web).

An open agentic website is a public website with: (1) a **public `.json` description** of its agent network,
(2) a **runtime** that runs it, (3) an **interface** for people, (4) a **BYOK** interface for the LLM.

| Tenet | Requirement | Care Relay |
|---|---|---|
| **1 · Common multi-agent representation** | Resolved Neuro SAN network JSON; agents have name, description, instructions, schemas, tools. | `sites/*/…network.json` — guardian front `care_companion` + `note_writer` sub-agent + 3 same-origin actions + two peer URLs; pharmacy `care_pharmacy` + 2 tools; clinic `care_clinic` + 1 tool. |
| **2 · Browser execution & site composition** | Peer identified by URL whose **final path component is its network name**; fetch `agent-manifest.json` from the site base, resolve `hocon`, fetch & validate the definition, run it with the caller's router; consent before every third-party contact; every hop repeats origin-policy and consent checks. | **`sites/guardian/runtime/care-runtime.js`** performs exactly this sequence **in the browser** (see §4-1): consent → allowed_peers → manifest → SHA-256 verify → network → SHA-256 verify → validate → run (browser fetch to peer actions, CORS) → audit. The server keeps `POST /api/relay/hop` as a compatible server-side path for API callers. |
| **3 · Pluggable inference** | Site may publish a default router; visitor may bring their own key; key stays in the browser. | BYOK panel on the dashboard (router URL · model · key kept in `sessionStorage` only). With a key, the approved peer reply is rephrased by the visitor's router; the key never reaches our server, manifests, prompts or audit log. Without a key, the built-in rule engine runs the whole flow. |
| **Trust boundary** | Untrusted instructions · explicit destinations · consent before contact · `sly_data` deny-by-default · bounded execution · fail closed. | Peer replies are treated as data; card shows the exact origin; consent is per hop and per origin per session; `sly_data` allow-list per destination; fetch timeouts 3.5 s; peer down → 502 + audit `error`, never fabricated facts. |

**Minimum public files** — each site serves: `agent-manifest.json`, `<network>.network.json`, `links.json`,
`site-actions.js`, `bridge/action-bridge.html`, `.well-known/agentic-web.json`. All with
`Access-Control-Allow-Origin: *` and CORS preflight (`OPTIONS` → 204).

---

## 4. The three sites & the relay

| Site | Origin (local default) | Role | Published network | Site actions (same-origin) |
|---|---|---|---|---|
| **보호자 대시보드** Guardian dashboard | `http://127.0.0.1:8083` | **Caller site** — UI + consent registry + audit + relay runtime | `care_relay` · front `care_companion` | `get_care_state` (read), `confirm_pickup_time` (**write**), `save_guardian_note` (**write**) |
| **햇살약국** Sunshine Pharmacy | `http://127.0.0.1:8084` | Peer (hop 1) | `care_pharmacy` | `pharmacy_check_interactions`, `pharmacy_list_pickup_slots` (read-like) |
| **푸른동네의원** Green Clinic | `http://127.0.0.1:8085` | Peer (hop 2) | `care_clinic` | `clinic_request_prescriber_check` (read-like) |

The guardian's `agent-manifest.json` and `links.json` are rewritten at serve time to the live peer origins
(`allowed_peers: [pharmacy origin, clinic origin]`), and the guardian network's placeholder peer URLs are replaced
with the live origins. In production, set the origins with `EXTRA_ALLOWED_PEERS` / the deployment's static files.

### One relay hop (what actually happens)

```mermaid
sequenceDiagram
  actor G as 보호자 (guardian)
  participant UI as Guardian UI (browser)
  participant S as Guardian server<br/>/api/relay/hop
  participant P as 햇살약국 origin

  G->>UI: "약국에 상호작용 확인 요청"
  UI-->>G: 🪪 Consent card (origin · purpose · request 140자 · reads · not shared)
  G->>UI: 이번 한 번만 허용 / 이 대화에서는 허용 / 거절
  UI->>S: POST /api/consent/decide → grantId (once) or session consent
  UI->>S: POST /api/relay/hop { sessionId, origin, networkUrl, request, fields, grantId? }
  S->>S: allowed_peers? · origin = URL origin? · fields ⊆ sly_data.allow[network]?
  S->>S: consent authorize (session+origin, or consume single-use grant)
  S->>P: GET /agent-manifest.json (timeout 3.5 s)
  P-->>S: { networks:[{name:'care_pharmacy', hocon:'./care_pharmacy.network.json'}], allowed_peers:[] }
  S->>P: GET /care_pharmacy.network.json → validate front_man + tools
  S->>P: POST /api/check-interactions { meds, newMed }
  P-->>S: { findings:[…], summary }
  S->>S: append hash-chained audit entry (consent + hop)
  S-->>UI: { reply, facts, fields, consentScope, auditSeq }
  UI-->>G: 응답 버블 (label · origin · scope chip) + 다음 단계 버튼
```

- **Consent before contact** — no manifest fetch happens without an authorized decision. `allow-once` produces a
  single-use grant bound to that origin and session; `allow-session` remembers that **origin only** for this session
  (reset button clears it).
- **Origin checks** — `origin` must equal the `networkUrl` origin; the manifest `hocon` must resolve on the same
  origin (`network_origin_mismatch` otherwise); any origin outside `allowed_peers` is refused with `peer_not_allowed`
  and logged.
- **Sly data** — the guardian manifest declares `sly_data: { default:'deny', allow: { care_pharmacy:['meds','newMed'], care_clinic:['meds','newMed'] } }`.
  The hop forwards only the fields named on the card and allowed for that destination. Private context
  (`guardian_contact`, `home_address`, `resident_id`, `insurance_id`) is never included. Request text is rejected if it
  looks like it carries a phone number, email, address, resident/insurance/card/account number.
- **Write confirmation** — `confirm_pickup_time` and `save_guardian_note` require `confirmed: true`, come from the
  guardian origin (cross-origin `Origin` header → 403) and show a browser confirmation modal (destination · action ·
  arguments) before the request is sent. Neither is cross-site.
- **Fail closed** — peer down / manifest or network invalid / tool error → `502` with
  `{ error:'peer_unavailable' | 'invalid_peer_manifest' | 'invalid_peer_network' | … }`, a clear message (KO/EN), and an
  audit entry with `outcome:'error'`. No guessed values.

### 4-1. Browser runtime — `sites/guardian/runtime/care-runtime.js`

MVP Profile 0.3 Tenet 2 says: *"A conforming runtime MUST be usable from a normal web page and MUST execute the published graph in JavaScript."* The official submission requirements ask for **"a `runtime` file that can run the agent network in the browser"**.

`sites/guardian/runtime/care-runtime.js` is that file. It is an ES module served from the guardian origin at **`/runtime/care-runtime.js`** (HTTP 200, CORS `*`), loaded by `index.html` (`modulepreload` + imported by `app.js`). The dashboard's hops, tamper simulation and prompt-injection simulation all run through it — **`app.js` never calls `/api/relay/hop`**.

What `createCareRuntime().runHop({ sessionId, origin, networkUrl, purpose, request, fields, grantId, lang })` does, in order:

1. **Sanitise** the request text (`sanitizeRequestText` → refuses phone / email / address / ID wording).
2. **Peer policy** — fetch the guardian manifest (§ `allowed_peers`, closed `peer_policy`) and run `checkPeerPolicy`.
3. **sly_data** — `filterForwardContext`: deny by default; only fields named for that destination network pass.
4. **Consent** — `POST /api/consent/authorize` against the session registry (origin + purpose + fields; allow-once grant, purpose-bound session consent, delegated grant, or a remembered rejection rule).
5. **Peer manifest** — `GET <peer>/agent-manifest.json` → **SHA-256 pin verify** against `integrity.json` (`integrity_mismatch` / `integrity_not_pinned`, fail-closed) → `validateAgentManifest`.
6. **Peer network** — resolve the manifest's `hocon` on the same origin (`network_origin_mismatch`) → `GET <peer>/<network>.network.json` → **SHA-256 pin verify** → `validateNetworkDefinition`.
7. **Run the front agent** — `runPeerAgent` with `callAction` = browser `fetch` POST to the peer's same-origin action endpoints (CORS).
8. **Audit** — `POST /api/audit/event` appends the hop (or block/error) to the server's hash-chained audit log; the server re-hashes the request/reply text itself and marks the entry `runtime: 'browser'`.

`runtime/lib/{policy,integrity,agents,data}.mjs` are **byte-identical copies** of `shared/*.mjs` (synced by `npm run build:runtime`, asserted equal by `tests/runtime.test.mjs`), so the guardian folder can be served statically on its own origin. They import **zero Node built-ins** — SHA-256 in `policy.mjs` is a synchronous pure-JS implementation (verified against the known `abc` vector) and JSON pin hashing in `integrity.mjs` uses WebCrypto `crypto.subtle`.

Also in the runtime: `simulateTamper()` wraps the peer fetch so one file arrives altered in transit and the real loader must fail closed (`integrity_mismatch`, audited, one-shot); `simulateInjection()` reruns the three-layer exfiltration demo with the browser-side policy modules (`blocked_injection`).

**Note on pins:** `integrity.json` pins the files **as committed on disk**. The guardian's own `agent-manifest.json` is served as a dynamic view (`allowed_peers` rewritten to the live peer origins), so neither the runtime nor `/api/integrity` compares that dynamic view with its disk pin — the other five artifacts and the guardian's on-disk template are the ones verified. Peer files (4 artifacts) are verified by the browser on every hop; `GET /api/integrity` still reports all 6/6.

**Compatibility:** `POST /api/relay/hop` is unchanged for API callers and its 42-test suite is untouched — the new runtime tests spin up the same three servers and run a hop with only the runtime's own fetches (asserting `/api/relay/hop` is never requested). In a headless Chromium run, the dashboard completed: consent card (diff + delegation line) → Allow once → pharmacy reply, deny + "Too much information" chip → reduced next card, tamper block, injection block, `chainValid: true`, hop audit entries marked `runtime: 'browser'`, zero console errors.

### Integrity verification — SHA-256 pins, fail-closed

`npm run build:networks` pins the canonical JSON SHA-256 of all six published files
(`guardian|pharmacy|clinic` × `agent-manifest.json` + `*.network.json`) in
`sites/guardian/integrity.json` (hashed with WebCrypto `crypto.subtle`, zero dependencies).
Before validating or trusting any peer manifest or network definition, the relay hashes the fetched JSON,
compares it with the pin, and **refuses to connect on a mismatch** (`integrity_mismatch`, HTTP 502) or when a
pin is missing (`integrity_not_pinned`). Nothing is forwarded; the attempt is written to the audit chain.

- `GET /api/integrity` verifies all six artifacts (guardian templates on disk, both peers fetched live by URL)
  and drives the **Integrity verified ✓ · 6/6 files · SHA-256 pinned** badge on the dashboard.
- **Tamper simulation (fail-closed block)** button → `POST /api/integrity/tamper-simulate` serves a one-shot,
  in-memory altered copy of the pharmacy manifest from the peer origin (nothing on disk changes), runs the real
  relay loader, and shows the blocked `integrity_mismatch` result with expected vs actual hash prefixes and an
  `integrity` audit entry. The hook clears after the single response, so live verification returns to 6/6.

### Prompt injection / `sly_data` exfiltration demo

**Prompt-injection / sly_data exfiltration demo** button → `POST /api/injection/simulate` simulates a hidden
instruction in a partner reply that tries to send `guardian_contact`, `home_address`, `resident_id` and `meds`
to `https://exfil.example/care_pharmacy`. Three independent layers refuse it, with zero peer contact:

1. `checkPeerPolicy` → `peer_not_allowed` (the exfiltration origin is not in `allowed_peers`);
2. `filterForwardContext` → `read_not_allowed` (sly_data deny-by-default; only `meds`/`newMed` are allowed for `care_pharmacy`);
3. `sanitizeRequestText` → `private_info_in_request` (contact/address/ID wording cannot leave in the request text).

The attempt is recorded in the audit hash chain as `type:'injection'`, **`outcome:'blocked_injection'`**,
`error:'read_not_allowed'`. Consent does not override it: even with a session approval for the pharmacy,
private fields cannot pass. The audit preview holds only field names and the destination, never private values.

### KO / EN language switch

The header has a **한국어 / EN** switch (`?lang=en|ko` also works). The choice is stored in `localStorage`; when
nothing is chosen, Korean browser locales get Korean and every other locale gets **English** (judge-friendly
default). Switching translates the dashboard chrome, chat, error messages, quick actions, consent-card copy
(`<care-consent-card lang="en">`), peer replies (interaction summary, pickup slots, prescriber reply) and the
`note_writer` draft (the message to the Korean parent stays Korean with an English gloss). Existing Korean
behaviour and API defaults are unchanged.

### Peer agents (synthetic, deterministic)

- **Pharmacy `care_pharmacy`** — checks interactions with the forwarded med list: finds the synthetic combination
  **이부프로펜 ↔ 암로디핀** ("확인이 필요한 조합이 1건") and lists the next refill date **2027-01-22 (금)** plus
  pickup slots (목요일 오전 10시 · 목요일 오후 2시 · 금요일 오후 3시).
- **Clinic `care_clinic`** — returns the synthetic prescriber check reply ("통증이 있을 때만 짧게 쓰는 것은 괜찮다고
  해요. 3일 이상 이어지면 외래 진료…").
- **Guardian `note_writer`** — drafts one 2-sentence warm Korean message (해요체, only given facts), shown in chat;
  saving it is a confirmed write.

All replies end with "(합성 데모 응답)". Nothing here is medical advice.

---

### 4-2. Winning-five patterns on the consent card (F1 · F2 · F3)

The consent card was already per-hop; these three features close the rest of the five-pattern loop (plain words: **delegate the task, keep the control**).

### F1 · Delegation Firewall — purpose binding + scope attenuation
- Every approval (one-time grant or session consent) now carries its **purpose** and its **field list** (the fields named on the card).
- A hop whose `purpose` differs from the approved purpose → **`403 purpose_mismatch`**; a hop asking for a field outside the approved list → **`403 field_not_allowed`** (audited `blocked`). The grant is not consumed by a refused attempt.
- **Re-delegation** (`POST /api/consent/decide` with `decision: 'delegate'` + `parentGrantId`): a peer that hands the same purpose on to another allowed site creates a child grant whose fields must be a **subset** of its parent's — trying to widen it is refused with **`scope_escalation`**; same purpose is required (`purpose_mismatch` otherwise). The child grant is audited with **`parentGrantId`** on the consent entry and on the hop entry.
- The card shows the shield line: *"🛡 Purpose-bound · if this site re-delegates: only these 2 fields (⊆)"*.
- Session consents are stored per `(origin, purpose)`: approving a second purpose for the same site creates a second consent row instead of silently widening the first. (API callers that omit `fields` keep the previous origin-scoped behaviour — the 42 earlier tests are unchanged.)

### F2 · Consent Diff — what is new, what this site already knows, what never moves
- Before a card is shown, the dashboard compares the requested fields with what this session already shared with that origin (`session.shared` from the registry) and the card displays:
  `New this time: 1 · Already shared with this site: 1 · Never shared: 5`
  with a **New** / **Already shared** chip on each read field and the "Not shared" chips (guardian contact · home address · resident ID · insurance ID · passwords/payment).
- Pure helper `computeConsentDiff()` in `shared/policy.mjs`; unit- and HTTP-tested.
- Approving still cannot open a field outside `sly_data.allow` — the server/runtime refuses it (`read_not_allowed`) regardless of the card.

### F3 · Rejection reason chips → session rules
- Pressing **Deny** on a card now asks for a reason: **Too much information** · **Don't send to this site** · **Not now** (or *Deny without a reason*).
- `too_much_info` → session rule stored → the **next card for that site** shows *"Last time you said: too much information → sending N fields only."* and the dashboard proposes fewer fields (`applyRejectionRule`: first half, at least one).
- `dont_send_to_site` → that origin is **auto-denied for the rest of the session**: the next attempt skips the card and the hop is refused with **`403 deny_by_user_rule`**, audited with that error. (It even beats a later grant.)
- `not_now` → **nothing is stored** (no rule, no deny); the next request shows the card again.
- `POST /api/session/reset` clears rules along with consents.

All three are exercised in `tests/consent-firewall.test.mjs` and in the headless Chromium smoke run.

---

## 5. Consent card UX — the piece we open-source

The component is [`consent-card/consent-card.js`](./consent-card/consent-card.js) (copied to `sites/guardian/consent-card.js`
so the guardian folder is self-contained; a test asserts the two copies match). Open `consent-card/index.html` for a
standalone two-hop demo.

Every card shows (top → bottom):

1. **Kicker** — "다른 사이트와 연결하려고 해요".
2. **Title** — "햇살약국 · Care Pharmacy에 요청을 보낼까요?".
3. **Destination origin** — `127.0.0.1:8084` (or `sunshine-pharmacy.example`) in a mono pill.
4. **Purpose** — chip: "복약 상호작용 확인".
5. **Request** — exact text, first 140 chars + **전체 보기**.
6. **What this site will read** — named fields only, with their values (지금 먹는 약 / 새로 처방된 약).
7. **Not shared** — chips (보호자 연락처 · 집 주소 · 주민등록번호 · 건강보험증 번호 · 비밀번호·결제 정보).
8. **🛡 Purpose-bound line** — "if this site re-delegates: only these N fields (⊆)" (F1).
9. **Consent diff** — "New this time: 1 · Already shared with this site: 1 · Never shared: 5" plus a **New** / **Already shared** chip on each read field (F2).
10. **Rule note (only after a remembered rejection)** — "Last time you said: too much information → sending N fields only." (F3).
11. **Session note** — approval remembered for this conversation (session) only; another site asks again.
12. **Three decisions, equal weight** — *이번 한 번만 허용* · *이 대화에서는 허용* · *거절* (then the rejection reason chips: Too much information · Don't send to this site · Not now).

Events: `care-consent-decision` → `{ decision: 'allow-once' | 'allow-session' | 'deny', origin, label }` (bubbles,
composed). No dependencies, works from `file://` as well as HTTPS.
The component carries its own **KO / EN** dictionary; the dashboard sets `lang="ko"` or `lang="en"` and
localises the origin label, purpose, request and read fields on every card.

---

## 6. Backend API (guardian origin)

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/health` | GET | service + live origins |
| `/api/care-state` | GET | synthetic parent meds, schedule, confirmed pickup, guardian notes |
| `/api/session?sessionId=` | GET | session consents (origin + purpose + fields), pending grants, denied origins, **rules** (F3), **shared** fields per origin (F2) |
| `/api/session/reset` | POST | clear session consents, rules and shared fields |
| `/api/consent/decide` | POST | validate origin ∈ `allowed_peers`, record deny (+ `reason`: `too_much_info` \| `dont_send_to_site` \| `not_now`), issue single-use grant / session consent (**`fields`** bound), or a **delegated** grant (`decision:'delegate'`, `parentGrantId`), append audit |
| `/api/consent/authorize` | POST | registry authorize used by the **browser runtime** before a hop: origin + purpose + fields → `purpose_mismatch` / `field_not_allowed` / `deny_by_user_rule` / `consent_required` |
| `/api/audit/event` | POST | same-origin audit append from the **browser runtime** (type `hop` \| `integrity` \| `injection`; server re-hashes; entry marked `runtime:'browser'`, optional `parentGrantId`) |
| `/api/relay/hop` | POST | server-side hop kept for API compatibility: policy → sly_data → consent authorize (purpose + fields) → peer manifest → **SHA-256 verify** → network → **verify** → validate → run tools → audit → reply (`lang:'en'` for English replies) |
| `/api/integrity` | GET | verify all six pinned manifests / network definitions (SHA-256) |
| `/api/integrity/tamper-simulate` | POST | one-shot in-memory tampered peer file → must fail closed (`integrity_mismatch`), audited |
| `/api/injection/simulate` | POST | simulated hidden-instruction exfiltration → blocked by sly_data, audited as `blocked_injection` |
| `/api/note` | POST | `note_writer` sub-agent draft (no write) |
| `/api/site-actions/confirm_pickup_time` | POST | **write**, requires `confirmed:true` + same-origin, audit |
| `/api/site-actions/save_guardian_note` | POST | **write**, requires `confirmed:true` + same-origin, audit |
| `/api/audit?sessionId=` | GET | audit entries + `chainValid` (hash-chain verification) |

Peer origins expose: `GET /api/pharmacy-state`, `POST /api/check-interactions`, `POST /api/list-pickup-slots`,
`GET /api/clinic-state`, `POST /api/request-prescriber-check`, plus their static manifests/network/links.

### Audit log

Every consent decision, hop attempt (ok / blocked / error), integrity check, blocked injection, note draft and
confirmed write is appended to `data/state.json` as an entry `{ seq, ts, prevHash, hash, type, sessionId, origin, network/action, purpose, decision, fields, outcome, requestPreview ≤140자, requestHash, replyPreview, replyHash }`.
`type` is one of `consent`, `hop`, `write`, `integrity`, `injection`; injection blocks carry `outcome:'blocked_injection'`.  `hash = sha256(fixed-field serialisation of the entry + prevHash)`, the first entry links to `GENESIS`. `verifyAuditChain()` re-computes the whole chain on every read (`chainValid` in the UI badge); tampering or removing an entry is detected (unit-tested). Previews are capped at 140/160 chars and never include private context.

### Persistence & configuration

`data/state.json` (git-ignored) stores care state + audit chain. Environment variables (local defaults preserved):

| env | Meaning | Default (local) |
|---|---|---|
| `SITE_ROLE` | `guardian` \| `pharmacy` \| `clinic` — start **only** that site in this instance | unset = all three |
| `PORT` | PaaS-assigned single port → used for the `SITE_ROLE` site (`<SITE>_PORT` overrides) | 8083 / 8084 / 8085 |
| `GUARDIAN_PORT` · `PHARMACY_PORT` · `CLINIC_PORT` | per-site port overrides | 8083 / 8084 / 8085 |
| `HOST` | listen address (`0.0.0.0` in a container, `127.0.0.1` locally) | 127.0.0.1 |
| `PUBLIC_GUARDIAN_ORIGIN` · `PUBLIC_PHARMACY_ORIGIN` · `PUBLIC_CLINIC_ORIGIN` | public HTTPS origin advertised instead of `http://host:port`; used for `allowed_peers`, `links.json`, the guardian network text and `/api/health` | unset = `http://127.0.0.1:<port>` |
| `PEER_TIMEOUT_MS` | peer fetch timeout | 3500 |
| `CARE_RELAY_DATA_DIR` | state + audit store | `./data` |
| `EXTRA_ALLOWED_PEERS` | comma-separated extra allowed origins | — |

`SITE_ROLE`/`PORT`/`PUBLIC_*_ORIGIN`/`PEER_TIMEOUT_MS` are tested in `tests/deploy-config.test.mjs` (including the unchanged all-local default). An unknown `SITE_ROLE` throws at startup.

---

## 7. Deployment (HTTPS + CORS) — prepared, not yet deployed

**Status:** deployment code is ready (`SITE_ROLE`, `PORT`, `PUBLIC_*_ORIGIN`, `PEER_TIMEOUT_MS`); **no public URL exists yet**. The committed `network.json` / `links.json` / `agent-manifest.json` files still carry the placeholder origins `https://sunshine-pharmacy.example` and `https://green-clinic.example`; the guardian server rewrites them at serve time, and `npm run build:networks` must be re-run after the real origins are chosen so `integrity.json` and `.well-known/agentic-web.json` are re-pinned. `LICENSE` is untouched (see §10).

The three sites need **three different HTTPS hosts** (origin = scheme + host + port). One instance per site:

```bash
# guardian instance (also the only one that serves the audit store)
SITE_ROLE=guardian PORT=$PORT HOST=0.0.0.0 \
PUBLIC_GUARDIAN_ORIGIN=https://<guardian-host> \
PUBLIC_PHARMACY_ORIGIN=https://<pharmacy-host> \
PUBLIC_CLINIC_ORIGIN=https://<clinic-host> \
npm start

# pharmacy instance and clinic instance: SITE_ROLE=pharmacy|clinic + PORT + the same PUBLIC_*_ORIGIN triple
```

Static-hosting note: the guardian folder is self-contained (including `runtime/` and its `lib/` copies), but the API endpoints (`/api/consent/*`, `/api/audit/*`, `/api/care-state`, `/api/site-actions/*`, `/api/integrity`) need the Node process, so run the Node server for the guardian origin (a VPS / PaaS with HTTPS in front). Peers only need their static files + `POST /api/*` action endpoints (same Node server, `SITE_ROLE=pharmacy|clinic`). Before hosting, run `npm run build:networks`.

---

## 8. 95-second English demo script (`video-script-en.md`)

Rules: **under 2:00**, **your own voice**, **no AI-generated narration/TTS**, public YouTube.
The full shot-by-shot English script (228 words, **1:35 = 95 seconds**, with recording checklist and YouTube
description) is in [`video-script-en.md`](./video-script-en.md). Record in English mode (`?lang=en`):

| Time | Picture | Beat |
|---|---|---|
| 0:00–0:08 | English dashboard, meds card | "Three medications, two sites that never see each other's data." |
| 0:08–0:22 | **Consent card #1** (Sunshine Pharmacy) | origin · purpose · request · reads · not shared |
| 0:22–0:36 | Allow once → pharmacy reply | one interaction finding, origin + scope shown |
| 0:36–0:48 | **Consent card #2** (Green Clinic) → Allow for this chat | a second site is a second card |
| 0:48–1:00 | **Prompt-injection / sly_data demo** | hidden instruction blocked, audit `blocked_injection` |
| 1:00–1:14 | **Tamper simulation (fail-closed)** | SHA-256 mismatch → relay refuses, audited |
| 1:14–1:26 | Audit chain + **한국어 / EN** switch | tamper-evident hash chain, bilingual dashboard |
| 1:26–1:35 | End card (repo + live URL) | three sites, one profile, MIT consent card |

---

## 9. Submission checklist & conformance checklist

### 9-1. Stage One — official submission requirements (pass/fail)

| # | Official requirement | Where it is | Status (2026-12-26) |
|---|---|---|---|
| 1 | Public site URL — 3 independent sites (guardian + 2 peers) on different HTTPS origins | `sites/*` + `SITE_ROLE`/`PUBLIC_*_ORIGIN` | ⛔ **not deployed yet** |
| 2 | Public `.json` describing an agent network and its capabilities | `agent-manifest.json` · `*.network.json` · `links.json` · `.well-known/agentic-web.json` at each site | ✅ files exist (CORS `*`) / ⛔ live URLs pending — placeholders `*.example` remain until deploy |
| 3 | **A `runtime` file that can run the agent network in the browser** | `sites/guardian/runtime/care-runtime.js` (+ `runtime/lib/*`) → `/runtime/care-runtime.js` HTTP 200; imported by `index.html` + `app.js`; hops run in the browser | ✅ implemented + tested (Node + headless Chromium) |
| 4 | Interface + consent before every third-party contact | guardian dashboard + `<care-consent-card>` (origin · purpose · request · fields · not shared · 3 equal buttons) | ✅ |
| 5 | (Optional) LLM/key settings UI | BYOK panel (router · model · key kept in `sessionStorage`) | ✅ |
| 6 | Interact with the site and other agentic sites | 3 same-origin actions (`get_care_state`, `confirm_pickup_time`, `save_guardian_note`) + 2 peer networks (`care_pharmacy`, `care_clinic`) | ✅ |
| 7 | Text description explaining features | this README + Devpost draft (not submitted) | ✅ draft |
| 8 | Demo video **under 2:00**, in-browser, **entrant explains**, public YouTube | `video-script-en.md` (95 s, own voice) | ⛔ **not recorded yet** |
| 9 | Screenshot ≥ 1 | English UI (`?lang=en`), synthetic data | ⛔ not captured yet (headless smoke screenshot exists only as local evidence) |
| 10 | (Optional) Otari account + one-line feedback | — | ❓ not checked |
| 11 | English materials | README · UI (`?lang=en`) · script | ✅ |
| 12 | New or significantly updated after 2026-11-11 | first commit 2026-12-18 | ✅ |
| 13 | Free access through the judging period (2027-01-12 03:00 – 2027-01-19 10:00 KST) | deployment + daily health check | ⛔ pending deployment |

### 9-2. Five winning patterns × baseline (one-time OAuth-style scope)

Baseline = a single-site assistant behind a one-time OAuth-style scope: one consent at sign-in, then silent cross-site calls. No numbers are claimed for the post-deploy E2E rows until the deployment is measured.

| # | Pattern | Baseline | Care Relay (this PR) | Evidence | Status |
|---|---|---|---|---|---|
| ① | **One concrete pain, one line** | "Connect your accounts" | "My mother takes three medications. Her pharmacy and her clinic never talk to each other." | README opening · `video-script-en.md` shot 1 | ✅ written |
| ② | **Automatic / human-approved / silent boundary** | approve once at sign-in, then silent | automatic: local read + summary; human-approved: one consent card per hop + write confirmation modal; silent: only when the user explicitly approved that origin + purpose for this session | `sites/guardian/app.js` · `consent-card/` · `shared/policy.mjs` (purpose-bound grants, field binding) | ✅ implemented + tested |
| ③ | **Denial / failure reason becomes a rule** | no reason asked, nothing remembered | Deny → reason chips (Too much information · Don't send to this site · Not now) → session rule; next card shows the reason and sends fewer fields; "don't send" auto-denies that origin (`deny_by_user_rule`) | F3 in `shared/policy.mjs` · `consent-card.js` · `app.js`; `tests/consent-firewall.test.mjs` | ✅ implemented + tested |
| ④ | **Baseline measured + limits stated** | — | local: **61/61** automated tests; post-deploy E2E matrix, tamper/injection counts and video remain **⏳ not measured / not recorded** (no invented numbers) | § Status above · tests | 🔎 local 61/61 · ⏳ deploy |
| ⑤ | **Check the original, show the log, win the first 15 seconds** | server logs | SHA-256 pins of every manifest/network verified before use (fail-closed, expected vs actual hash prefixes shown); hash-chained audit log re-verified on every read; card shows origin · purpose · request · fields · not shared in the first seconds | `shared/integrity.mjs` · `/api/integrity` · audit chain · tamper + injection demos (browser runtime) | ✅ implemented + tested |

### 9-3. Submission checklist (not done yet)

- [ ] Deploy 3 independent HTTPS origins (`SITE_ROLE` · `PORT` · `PUBLIC_*_ORIGIN`) → re-run `npm run build:networks` → commit the re-pinned `integrity.json` / `.well-known`
- [ ] Replace `*.example` placeholders in the root reference `network.json` / `agent-manifest.json` / `links.json` (or mark them clearly as reference drafts)
- [ ] Record the < 2:00 English own-voice video, upload public YouTube, attach `.srt`
- [ ] Capture English UI screenshots (consent card · injection block · tamper block)
- [ ] Submit on Devpost before 2027-01-11 22:00 KST (deadline 2027-01-12 01:00 KST)
- [ ] (optional) Otari account + one-line improvement suggestion

### 9-4. Conformance (implemented & tested in this repo)

- [x] `agent-manifest.json` at each site base, CORS-enabled
- [x] `*.network.json` resolved, data-only, validated (`validateNetworkDefinition`)
- [x] `links.json`, `bridge/`, `.well-known/` present (`npm run build:networks`)
- [x] **Browser runtime** `sites/guardian/runtime/care-runtime.js` executes the network in the browser; `app.js` no longer calls `/api/relay/hop`
- [x] Runtime library copies are byte-identical to `shared/*.mjs` and import no Node built-ins (pure-JS SHA-256 + WebCrypto)
- [x] Server `/api/relay/hop` kept compatible for API callers (all 42 earlier tests green)
- [x] LLM/key settings UI (BYOK) present on the guardian dashboard
- [x] Consent before any third-party contact; origin + purpose shown; per hop; session-scoped by origin + purpose
- [x] **F1 Delegation Firewall**: purpose binding, field binding, re-delegation scope attenuation (`scope_escalation`), `parentGrantId` in audit
- [x] **F2 Consent Diff**: new this time / already shared with this site / never shared
- [x] **F3 rejection reasons as session rules**: `too_much_info` reduces the next card's fields, `dont_send_to_site` → `deny_by_user_rule`, `not_now` stores nothing
- [x] `allowed_peers` / `peer_policy` closed; `sly_data` deny-by-default with named allow rules
- [x] Fails closed with a clear message when a peer is down or its network is invalid
- [x] SHA-256 integrity pins for every manifest/network; tampered file → `integrity_mismatch` fail-closed + audit (in the browser runtime too)
- [x] Prompt-injection exfiltration blocked by sly_data and recorded as `blocked_injection` (in the browser runtime too)
- [x] KO / EN switch (English default for non-Korean browsers) across dashboard, consent card and peer replies
- [x] Production origin switches (`SITE_ROLE` · `PORT` · `PUBLIC_*_ORIGIN` · `PEER_TIMEOUT_MS`) with the local default kept
- [x] 95-second English own-voice demo script (`video-script-en.md`) with no AI narration

---

## 10. Synthetic-data & safety note

Every name, drug, dosage, date and reply in this repo is **invented for the demo**. Care Relay gives no medical
advice: the agents repeat what a pharmacy/clinic agent replied and always tell the guardian to confirm with a
pharmacist or prescriber. No real person's health data is collected, stored or sent.

## 11. License

MIT — see [`LICENSE`](./LICENSE). The Open Agentic Web specification and reference implementation belong to their
publishers (Apache-2.0, Cognizant AI Lab).
