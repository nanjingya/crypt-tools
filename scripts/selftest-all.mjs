/**
 * 串行运行全部自测脚本
 */
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const dir = path.dirname(fileURLToPath(import.meta.url))
const scripts = [
  'selftest-p0.mjs',
  'selftest-p1p2.mjs',
  'selftest-pqc.mjs',
  'selftest-pqc-cert.mjs',
  'selftest-gm.mjs',
  'selftest-x509-native.mjs',
  'interop-openssl.mjs',
  'selftest-pbes2.mjs',
  'selftest-kex.mjs',
  'selftest-sym.mjs',
]

let failed = false
for (const name of scripts) {
  console.log(`\n>>>>>>>> ${name}`)
  const r = spawnSync(process.execPath, [path.join(dir, name)], {
    stdio: 'inherit',
    cwd: path.join(dir, '..'),
  })
  if (r.status !== 0) {
    failed = true
    console.error(`FAILED: ${name}`)
  }
}

if (failed) {
  process.exitCode = 1
} else {
  console.log('\n======== ALL CRYPTO SELFTESTS PASSED ========')
}
