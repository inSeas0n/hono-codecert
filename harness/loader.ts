import crypto from 'node:crypto'
import fs from 'node:fs'
import { builtinModules } from 'node:module'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as esbuild from 'esbuild'

const HARNESS_DIR = path.dirname(fileURLToPath(import.meta.url))
const PINNED_HONO_VERSION = '5.0.5'

const NODE_BUILTINS: ReadonlySet<string> = new Set([
  ...builtinModules,
  ...builtinModules.map((m) => `node:${m}`),
])

export interface LoadedHonoBundle<T = Record<string, unknown>> {
  mod: T
  honoSrcRoot: string
  honoVersion: string
  bundledHonoFiles: string[]
}

function isInsideDir(parentDir: string, candidatePath: string): boolean {
  const rel = path.relative(parentDir, candidatePath)
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
}

export function resolveExpectedHonoSrc(explicitDir?: string): {
  srcRoot: string
  honoVersion: string
} {
  const raw =
    explicitDir ??
    process.env.HONO_EXPECTED_SRC ??
    path.resolve(HARNESS_DIR, '..', 'third_party', 'hono', 'src')
  const srcRoot = fs.realpathSync(path.resolve(raw))
  const sentinel = path.join(srcRoot, 'hono-base.ts')
  if (!fs.existsSync(sentinel)) {
    throw new Error(`ORIGIN_LOCK_ERROR: missing Hono sentinel at ${sentinel}`)
  }
  const pkgPath = path.resolve(srcRoot, '..', 'package.json')
  if (!fs.existsSync(pkgPath)) {
    throw new Error(`ORIGIN_LOCK_ERROR: missing Hono package.json at ${pkgPath}`)
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as {
    name?: string
    version?: string
  }
  if (pkg.name !== 'hono' || pkg.version !== PINNED_HONO_VERSION) {
    throw new Error(
      `ORIGIN_LOCK_ERROR: expected hono@${PINNED_HONO_VERSION}, found ${String(pkg.name)}@${String(pkg.version)}`
    )
  }
  const thirdPartyNm = path.resolve(srcRoot, '..', 'node_modules')
  if (fs.existsSync(thirdPartyNm)) {
    throw new Error(`ORIGIN_LOCK_ERROR: forbidden node_modules detected in third_party/hono`)
  }
  return { srcRoot, honoVersion: pkg.version }
}

function resolveHonoRelativeFile(importerDir: string, spec: string): string | null {
  const base = path.resolve(importerDir, spec)
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.mts`,
    path.join(base, 'index.ts'),
    path.join(base, 'index.tsx'),
  ]
  for (const cand of candidates) {
    if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
      return fs.realpathSync(cand)
    }
  }
  return null
}

function createOriginLockPlugin(
  expectedSrc: string,
  bundledFiles: Set<string>
): esbuild.Plugin {
  return {
    name: 'hono-codecert-origin-lock',
    setup(build) {
      build.onResolve({ filter: /^\./ }, (args) => {
        if (!args.importer) {
          return null
        }
        const importerReal = fs.existsSync(args.importer)
          ? fs.realpathSync(args.importer)
          : args.importer
        const resolved = resolveHonoRelativeFile(path.dirname(importerReal), args.path)
        if (!resolved) {
          return {
            errors: [
              {
                text: `ORIGIN_LOCK_ERROR: unresolved relative import '${args.path}' from '${importerReal}'`,
              },
            ],
          }
        }
        if (!isInsideDir(expectedSrc, resolved)) {
          return {
            errors: [
              {
                text: `ORIGIN_LOCK_ERROR: resolved '${resolved}' escapes expected Hono src '${expectedSrc}'`,
              },
            ],
          }
        }
        if (resolved.includes(`${path.sep}node_modules${path.sep}`)) {
          return {
            errors: [
              {
                text: `ORIGIN_LOCK_ERROR: node_modules import disallowed in Hono bundle: '${resolved}'`,
              },
            ],
          }
        }
        bundledFiles.add(resolved)
        return { path: resolved }
      })

      build.onResolve({ filter: /^[^.]/ }, (args) => {
        if (NODE_BUILTINS.has(args.path)) {
          return { path: args.path, external: true }
        }
        if (path.isAbsolute(args.path) || args.path.startsWith('/')) {
          if (fs.existsSync(args.path)) {
            const real = fs.realpathSync(args.path)
            if (isInsideDir(expectedSrc, real)) {
              bundledFiles.add(real)
              return { path: real }
            }
          }
          return {
            errors: [
              {
                text: `ORIGIN_LOCK_ERROR: absolute import '${args.path}' escapes expected Hono src '${expectedSrc}'`,
              },
            ],
          }
        }
        return {
          errors: [
            {
              text: `ORIGIN_LOCK_ERROR: unexpected bare external specifier '${args.path}' in zero-dep Hono bundle`,
            },
          ],
        }
      })
    },
  }
}

export async function loadHonoModulesBundle<T = Record<string, unknown>>(
  namedEntries: Readonly<Record<string, string>>,
  explicitHonoSrc?: string
): Promise<LoadedHonoBundle<T>> {
  const { srcRoot, honoVersion } = resolveExpectedHonoSrc(explicitHonoSrc)

  const imports: string[] = []
  const exportsList: string[] = []
  let idx = 0
  for (const [alias, relPosix] of Object.entries(namedEntries)) {
    const abs = fs.realpathSync(path.resolve(srcRoot, relPosix))
    if (!isInsideDir(srcRoot, abs)) {
      throw new Error(`ORIGIN_LOCK_ERROR: entry '${relPosix}' escapes '${srcRoot}'`)
    }
    const varName = `__h${idx++}`
    imports.push(`import * as ${varName} from ${JSON.stringify(abs)};`)
    exportsList.push(`export const ${alias} = ${varName};`)
  }

  const bundledFiles = new Set<string>()
  const result = await esbuild.build({
    stdin: {
      contents: `${imports.join('\n')}\n${exportsList.join('\n')}\n`,
      resolveDir: srcRoot,
      loader: 'ts',
    },
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node24',
    write: false,
    logLevel: 'silent',
    plugins: [createOriginLockPlugin(srcRoot, bundledFiles)],
  })

  if (result.outputFiles.length !== 1) {
    throw new Error(`ESBUILD_BUNDLE_ERROR: expected 1 output file, got ${result.outputFiles.length}`)
  }
  for (const f of bundledFiles) {
    if (!isInsideDir(srcRoot, f)) {
      throw new Error(`ORIGIN_LOCK_ERROR: bundled file '${f}' escapes '${srcRoot}'`)
    }
  }

  const code = result.outputFiles[0].text
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hono-codecert-esm-'))
  try {
    const bundlePath = path.join(tmpDir, `hono_${crypto.randomBytes(6).toString('hex')}.mjs`)
    fs.writeFileSync(bundlePath, code, 'utf-8')
    const mod = (await import(pathToFileURL(bundlePath).href)) as T
    return {
      mod,
      honoSrcRoot: srcRoot,
      honoVersion,
      bundledHonoFiles: [...bundledFiles].sort(),
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

export async function verifyOriginLockRejectsPosixAbsolute(explicitHonoSrc?: string): Promise<void> {
  const { srcRoot } = resolveExpectedHonoSrc(explicitHonoSrc)
  const bundledFiles = new Set<string>()
  let caught = false
  try {
    await esbuild.build({
      stdin: {
        contents: `import '/tmp/outside_hono_origin_lock_probe.ts';\n`,
        resolveDir: srcRoot,
        loader: 'ts',
      },
      bundle: true,
      platform: 'node',
      format: 'esm',
      target: 'node24',
      write: false,
      logLevel: 'silent',
      plugins: [createOriginLockPlugin(srcRoot, bundledFiles)],
    })
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    if (msg.includes('ORIGIN_LOCK_ERROR')) {
      caught = true
    } else {
      throw err
    }
  }
  if (!caught) {
    throw new Error('ORIGIN_LOCK_SELF_TEST_FAILED: POSIX absolute import bypassed origin lock')
  }
}
