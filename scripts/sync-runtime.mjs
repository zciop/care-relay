// Sync the browser runtime's library copies with the canonical shared modules.
//
//   shared/policy.mjs    → sites/guardian/runtime/lib/policy.mjs
//   shared/integrity.mjs → sites/guardian/runtime/lib/integrity.mjs
//   shared/agents.mjs    → sites/guardian/runtime/lib/agents.mjs
//   shared/data.mjs      → sites/guardian/runtime/lib/data.mjs
//   shared/receipt.mjs   → sites/guardian/runtime/lib/receipt.mjs
//   shared/card-json.mjs → sites/guardian/runtime/lib/card-json.mjs
//
// Why copies: the guardian folder is served on its own origin (statically in
// production), so everything the browser runtime imports must live inside
// sites/guardian/. tests/runtime.test.mjs asserts the copies stay byte-identical.
//
//   npm run build:runtime          (also run first by npm run build:networks)
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const RUNTIME_LIB_FILES = ['policy.mjs', 'integrity.mjs', 'agents.mjs', 'data.mjs', 'receipt.mjs', 'card-json.mjs']

export function syncRuntimeLib(root = resolve(dirname(fileURLToPath(import.meta.url)), '..')) {
  const dest = join(root, 'sites', 'guardian', 'runtime', 'lib')
  mkdirSync(dest, { recursive: true })
  const updated = []
  for (const file of RUNTIME_LIB_FILES) {
    const from = join(root, 'shared', file)
    if (!existsSync(from)) throw new Error(`missing shared module: ${from}`)
    const to = join(dest, file)
    const next = readFileSync(from)
    const prev = existsSync(to) ? readFileSync(to) : null
    if (!prev || !prev.equals(next)) {
      copyFileSync(from, to)
      updated.push(file)
    }
  }
  return updated
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url
if (isMain) {
  const updated = syncRuntimeLib()
  console.log(updated.length ? `✓ runtime/lib synced: ${updated.join(', ')}` : '✓ runtime/lib already in sync')
}
