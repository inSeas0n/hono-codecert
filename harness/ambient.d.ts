declare module 'node:crypto' {
  export function randomBytes(size: number): { toString(encoding: 'hex'): string }
}

declare module 'node:fs' {
  export function existsSync(p: string): boolean
  export function realpathSync(p: string): string
  export function readFileSync(p: string, encoding: 'utf-8'): string
  export function writeFileSync(p: string, data: string, encoding: 'utf-8'): void
  export function mkdtempSync(prefix: string): string
  export function rmSync(p: string, opts?: { recursive?: boolean; force?: boolean }): void
  export function statSync(p: string): { isFile(): boolean; isDirectory(): boolean }
}

declare module 'node:module' {
  export const builtinModules: string[]
}

declare module 'node:os' {
  export function tmpdir(): string
}

declare module 'node:path' {
  export const sep: string
  export function dirname(p: string): string
  export function join(...paths: string[]): string
  export function resolve(...paths: string[]): string
  export function relative(from: string, to: string): string
  export function isAbsolute(p: string): boolean
}

declare module 'node:url' {
  export function fileURLToPath(url: string | URL): string
  export function pathToFileURL(p: string): URL
}

interface NodeProcess {
  readonly argv: string[]
  readonly env: Record<string, string | undefined>
  readonly stdout: { write(chunk: string): boolean }
  readonly stderr: { write(chunk: string): boolean }
  exitCode?: number
  on(event: 'uncaughtException', listener: (err: unknown) => void): void
  off(event: 'uncaughtException', listener: (err: unknown) => void): void
}

declare const process: NodeProcess
