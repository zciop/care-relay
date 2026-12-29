// 돌봄 릴레이 (Care Relay) — Ed25519 signing keys for consent receipts (v3).
//
// Only the guardian signs receipts. Peers fetch the PUBLIC key document at
//   GET /.well-known/consent-receipt-key.json
// so a pharmacy can verify a receipt but can never mint one.
//
// Key source order:
//   1) env.CARE_RECEIPT_PRIVATE_KEY   (PKCS#8 PEM, or the same PEM base64-encoded)
//   2) <dataDir>/receipt-key.pem      (created with mode 0600 if missing)
//   3) generateKeyPairSync('ed25519') → saved to <dataDir>/receipt-key.pem
import crypto from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

function decodeEnvKey(raw) {
  const text = String(raw || '').trim()
  if (!text) return null
  if (text.includes('-----BEGIN')) return text
  try {
    const decoded = Buffer.from(text, 'base64').toString('utf8')
    if (decoded.includes('-----BEGIN')) return decoded
  } catch {
    /* fall through */
  }
  return null
}

export function loadOrCreateReceiptKeys({ dataDir, env = process.env } = {}) {
  let privateKey = null
  const fromEnv = decodeEnvKey(env.CARE_RECEIPT_PRIVATE_KEY)
  if (fromEnv) {
    privateKey = crypto.createPrivateKey(fromEnv)
  } else {
    const keyPath = join(dataDir, 'receipt-key.pem')
    if (existsSync(keyPath)) {
      privateKey = crypto.createPrivateKey(readFileSync(keyPath, 'utf8'))
    } else {
      const pair = crypto.generateKeyPairSync('ed25519')
      privateKey = pair.privateKey
      mkdirSync(dataDir, { recursive: true })
      writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
      try {
        chmodSync(keyPath, 0o600)
      } catch {
        /* best effort on filesystems without POSIX modes */
      }
    }
  }
  const publicKey = crypto.createPublicKey(privateKey)
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  const kid = crypto.createHash('sha256').update(spki).digest('hex').slice(0, 16)
  const jwk = publicKey.export({ format: 'jwk' }) // { kty:'OKP', crv:'Ed25519', x }
  const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x }

  return {
    kid,
    publicJwk,
    sign(signingInput) {
      return crypto.sign(null, Buffer.from(String(signingInput), 'utf8'), privateKey)
    },
    verify(signingInput, sigBytes) {
      try {
        return crypto.verify(null, Buffer.from(String(signingInput), 'utf8'), publicKey, Buffer.from(sigBytes))
      } catch {
        return false
      }
    },
    publicDocument(issuer) {
      return {
        v: 1,
        alg: 'EdDSA',
        crv: 'Ed25519',
        kid,
        publicKeyJwk: publicJwk,
        issuer,
        validFrom: new Date().toISOString(),
      }
    },
  }
}

/** Verify a receipt signature against a public JWK (a peer only has the JWK). */
export function verifyWithJwk(signingInput, sigBytes, jwk) {
  try {
    if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.x) return false
    const key = crypto.createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, format: 'jwk' })
    return crypto.verify(null, Buffer.from(String(signingInput), 'utf8'), key, Buffer.from(sigBytes))
  } catch {
    return false
  }
}
