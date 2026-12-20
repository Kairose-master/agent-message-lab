/**
 * Live Node.js adapter for the compiled Rust `ac-kernel-cli` binary (H-22).
 * Streams NDJSON evaluation requests across AML-001 .. AML-010 to `ac-kernel-cli`
 * and returns exact kernel decisions plus measured end-to-end throughput.
 */
import { existsSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

export const DEFAULT_AC_KERNEL_BIN = path.resolve(
  __dirname,
  '../../agent-ifc-boundaries/kernel/ac-kernel/target/release/ac-kernel-cli'
)

export function resolveAcKernelBin(binPath = process.env.AC_KERNEL_BIN || DEFAULT_AC_KERNEL_BIN) {
  return binPath && existsSync(binPath) ? binPath : null
}

/**
 * Evaluate an array of vector requests via the compiled Rust `ac-kernel-cli` NDJSON stream.
 * Each vector: { id?, suite: 'AML-001'..'AML-010', preset?: 'B3', nowMs?: number, input: object }
 *
 * @param {Array<object>} vectors
 * @param {{ binPath?: string, timeoutMs?: number }} [opts]
 * @returns {{ binPath: string, decisions: Array<object>, wallTimeMs: number, vectorsPerSec: number }}
 */
export function evaluateWithRustKernel(vectors, opts = {}) {
  const binPath = resolveAcKernelBin(opts.binPath)
  if (!binPath) {
    throw new Error(`ac-kernel-cli binary not found (checked ${opts.binPath || process.env.AC_KERNEL_BIN || DEFAULT_AC_KERNEL_BIN})`)
  }
  if (!Array.isArray(vectors) || vectors.length === 0) {
    return { binPath, decisions: [], wallTimeMs: 0, vectorsPerSec: 0 }
  }

  const ndjson = vectors.map(v => JSON.stringify(v)).join('\n') + '\n'
  const t0 = process.hrtime.bigint()
  const proc = spawnSync(binPath, [], {
    input: ndjson,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: opts.timeoutMs ?? 30000
  })
  const elapsedNs = Number(process.hrtime.bigint() - t0)
  const wallTimeMs = elapsedNs / 1e6

  if (proc.error) {
    throw proc.error
  }
  if (proc.status !== 0) {
    throw new Error(`ac-kernel-cli exited with status ${proc.status}: ${proc.stderr || proc.stdout}`)
  }

  const lines = proc.stdout.split('\n').filter(l => l.trim().length > 0)
  if (lines.length !== vectors.length) {
    throw new Error(`ac-kernel-cli returned ${lines.length} decisions for ${vectors.length} vectors`)
  }
  const decisions = lines.map(l => JSON.parse(l))
  const vectorsPerSec = wallTimeMs > 0 ? Math.round((vectors.length / wallTimeMs) * 1000) : 0

  return { binPath, decisions, wallTimeMs, vectorsPerSec }
}
