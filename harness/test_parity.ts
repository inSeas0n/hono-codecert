import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadHonoModulesBundle, verifyOriginLockRejectsPosixAbsolute } from './loader.ts'

const HARNESS_DIR = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HARNESS_DIR, '..')

interface GoldenVectorRow {
  id: string
  advisory: string
  kind: string
  expected_ok: boolean
  expected_code: number
  payload_tag: string
  param_a: number
  param_b: number
}

interface GoldenVectorFile {
  schema_version: string
  upstream_repo: string
  upstream_tag: string
  upstream_commit: string
  total_vectors: number
  accept_vectors: number
  reject_vectors: number
  vectors: GoldenVectorRow[]
}

interface HonoLike {
  get(path: string, ...handlers: unknown[]): HonoLike
  post(path: string, ...handlers: unknown[]): HonoLike
  put(path: string, ...handlers: unknown[]): HonoLike
  delete(path: string, ...handlers: unknown[]): HonoLike
  patch(path: string, ...handlers: unknown[]): HonoLike
  all(path: string, ...handlers: unknown[]): HonoLike
  use(path: string, ...handlers: unknown[]): HonoLike
  onError(handler: (err: Error, c: { text(t: string, s?: number): Response }) => Response): HonoLike
  fetch(req: Request): Response | Promise<Response>
  request(input: Request | string, init?: RequestInit): Response | Promise<Response>
}

interface RouterLike {
  add(method: string, path: string, handler: unknown): void
  match(method: string, path: string): [Array<[unknown, Record<string, string>]>]
}

interface HonoBundle {
  hono: { Hono: new (opts?: { strict?: boolean; router?: RouterLike; getPath?: (req: Request) => string }) => HonoLike }
  trieRouter: { TrieRouter: new () => RouterLike }
  linearRouter: { LinearRouter: new () => RouterLike }
  patternRouter: { PatternRouter: new () => RouterLike }
  url: { getPath: (req: Request) => string }
  mount: { mount: (handler: (req: Request) => Response | Promise<Response>) => unknown }
  serveStatic: {
    serveStatic: (opts: {
      root?: string
      allowPercentInPath?: boolean
      rewriteRequestPath?: (p: string) => string
      onNotFound?: (p: string) => void | Promise<void>
      getContent: (p: string) => Promise<string | Response | null>
    }) => unknown
  }
  validator: {
    validator: (
      target: 'json' | 'form',
      fn: (value: unknown, c: { text(t: string, s?: number): Response }) => unknown
    ) => unknown
  }
  bodyLimit: {
    bodyLimit: (opts: { maxSize: number; onError?: (c: { text(t: string, s?: number): Response }) => Response }) => unknown
  }
  methodOverride: {
    methodOverride: (opts: { app: HonoLike; header?: string; query?: string; form?: string }) => unknown
  }
  cookie: {
    getSignedCookie: (c: unknown, secret: string, key: string) => Promise<string | undefined | false>
    generateSignedCookie: (name: string, value: string, secret: string) => Promise<string>
  }
  jsxBase: { jsx: (tag: unknown, props: Record<string, unknown>, ...children: unknown[]) => unknown }
  jsxStreaming: {
    StreamingContext: { Provider: unknown }
    Suspense: unknown
    renderToReadableStream: (content: unknown) => ReadableStream<Uint8Array>
  }
  jsxDomServer: {
    renderToReadableStream: (element: unknown) => Promise<ReadableStream<Uint8Array>>
  }
}

const ENTRY_MAP = {
  hono: 'hono.ts',
  trieRouter: 'router/trie-router/index.ts',
  linearRouter: 'router/linear-router/index.ts',
  patternRouter: 'router/pattern-router/index.ts',
  url: 'utils/url.ts',
  mount: 'middleware/mount/index.ts',
  serveStatic: 'middleware/serve-static/index.ts',
  validator: 'validator/validator.ts',
  bodyLimit: 'middleware/body-limit/index.ts',
  methodOverride: 'middleware/method-override/index.ts',
  cookie: 'helper/cookie/index.ts',
  jsxBase: 'jsx/base.ts',
  jsxStreaming: 'jsx/streaming.ts',
  jsxDomServer: 'jsx/dom/server.ts',
} as const

function mutateNonCanonicalB64Sig(canonicalSig: string, bitDelta: number): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  const ch = canonicalSig[42]
  const idx = alphabet.indexOf(ch)
  if (idx < 0 || idx % 4 !== 0) {
    throw new Error(`Unexpected 43rd Base64 character '${ch}' (idx=${idx})`)
  }
  const mutatedChar = alphabet[idx + (bitDelta % 3) + 1]
  return canonicalSig.slice(0, 42) + mutatedChar + canonicalSig.slice(43)
}

async function readStreamText(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader()
  const dec = new TextDecoder()
  let out = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    out += dec.decode(value, { stream: true })
  }
  return out + dec.decode()
}

function makeChunkedStream(sizes: number[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const sz of sizes) {
        controller.enqueue(new Uint8Array(sz).fill(65))
      }
      controller.close()
    },
  })
}

async function evalVector(b: HonoBundle, v: GoldenVectorRow): Promise<{ ok: boolean; code: number; detail: string }> {
  const { advisory, payload_tag: tag, param_a: pa, param_b: pb } = v

  if (advisory === 'H1') {
    const protoObj = Object.prototype as Record<string, unknown>
    try {
      if (tag === 'trie_get_param') {
        const r = new b.trieRouter.TrieRouter()
        r.add('GET', '/users/:id{[0-9]+}', 'h')
        const [m] = r.match('GET', '/users/42')
        return { ok: m.length === 1 && m[0][1].id === '42', code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'trie_post_slug') {
        const r = new b.trieRouter.TrieRouter()
        r.add('POST', '/items/:slug', 'h')
        const [m] = r.match('POST', '/items/book')
        return { ok: m.length === 1 && m[0][1].slug === 'book', code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'trie_put_static') {
        const r = new b.trieRouter.TrieRouter()
        r.add('PUT', '/hello', 'h')
        const [m] = r.match('PUT', '/hello')
        return { ok: m.length === 1, code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'trie_delete_nested') {
        const r = new b.trieRouter.TrieRouter()
        r.add('DELETE', '/a/b/c', 'h')
        const [m] = r.match('DELETE', '/a/b/c')
        return { ok: m.length === 1, code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'trie_patch_status') {
        const r = new b.trieRouter.TrieRouter()
        r.add('PATCH', '/v1/status', 'h')
        const [m] = r.match('PATCH', '/v1/status')
        return { ok: m.length === 1, code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'linear_get_param') {
        const r = new b.linearRouter.LinearRouter()
        r.add('GET', '/users/:id', 'h')
        const [m] = r.match('GET', '/users/7')
        return { ok: m.length === 1 && m[0][1].id === '7', code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'linear_post_regex') {
        const r = new b.linearRouter.LinearRouter()
        r.add('POST', '/files/:name{[a-z]+}', 'h')
        const [m] = r.match('POST', '/files/readme')
        return { ok: m.length === 1 && m[0][1].name === 'readme', code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'linear_get_health') {
        const r = new b.linearRouter.LinearRouter()
        r.add('GET', '/health', 'h')
        const [m] = r.match('GET', '/health')
        return { ok: m.length === 1, code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'pattern_get_digits') {
        const r = new b.patternRouter.PatternRouter()
        r.add('GET', '/posts/:id{[0-9]+}', 'h')
        const [m] = r.match('GET', '/posts/99')
        return { ok: m.length === 1 && m[0][1].id === '99', code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag === 'pattern_noncap_grp') {
        const r = new b.patternRouter.PatternRouter()
        r.add('GET', '/tags/:t{(?:a|b)}', 'h')
        const [m] = r.match('GET', '/tags/b')
        return { ok: m.length === 1 && m[0][1].t === 'b', code: m.length === 1 ? 200 : 400, detail: tag }
      }
      if (tag.startsWith('trie_proto_method_')) {
        const pth = pb === 1 ? '/hello' : pb === 2 ? '/api' : '/items'
        const r = new b.trieRouter.TrieRouter()
        r.add('GET', pth, 'h')
        const [m] = r.match('__proto__', pth)
        const polluted = Object.prototype.hasOwnProperty.call(protoObj, 'params')
        const accepted = m.length > 0 || polluted
        return { ok: accepted, code: accepted ? 200 : 400, detail: `handlers=${m.length} polluted=${polluted}` }
      }
      if (tag.startsWith('trie_proto_param_')) {
        const pth = pb === 4 ? '/users/:__proto__' : '/:__proto__/info'
        const r = new b.trieRouter.TrieRouter()
        let accepted = true
        try {
          r.add('GET', pth, 'h')
        } catch {
          accepted = false
        }
        return { ok: accepted, code: accepted ? 200 : 400, detail: tag }
      }
      if (tag.startsWith('linear_proto_param_')) {
        const pth = pb === 1 ? '/a/:__proto__' : '/:__proto__'
        const r = new b.linearRouter.LinearRouter()
        let accepted = true
        try {
          r.add('GET', pth, 'h')
        } catch {
          accepted = false
        }
        return { ok: accepted, code: accepted ? 200 : 400, detail: tag }
      }
      if (tag.startsWith('pattern_')) {
        const pth =
          tag === 'pattern_backref_1'
            ? '/a/:id{(a)\\1}'
            : tag === 'pattern_named_grp'
              ? '/a/:id{(?<g>a)}'
              : '/a/:id{^[0-9]+}'
        const r = new b.patternRouter.PatternRouter()
        let accepted = true
        try {
          r.add('GET', pth, 'h')
        } catch {
          accepted = false
        }
        return { ok: accepted, code: accepted ? 200 : 400, detail: tag }
      }
    } finally {
      if (Object.prototype.hasOwnProperty.call(protoObj, 'params')) {
        delete protoObj.params
      }
    }
  }

  if (advisory === 'H2') {
    if (tag.startsWith('getpath_schemeless_')) {
      const cases: Record<string, [string, string]> = {
        getpath_schemeless_admin: ['/admin/secret', '/admin/secret'],
        getpath_schemeless_nested: ['/a/b/c', '/a/b/c'],
        getpath_schemeless_query: ['/users/42?q=1', '/users/42'],
        getpath_schemeless_single: ['/only', '/only'],
        getpath_schemeless_hash: ['/api/v1#frag', '/api/v1'],
      }
      const [rawUrl, expectedPath] = cases[tag]
      const got = b.url.getPath({ url: rawUrl } as Request)
      const ok = got === expectedPath
      return { ok, code: ok ? 200 : 400, detail: `got=${got}` }
    }
    if (tag.startsWith('mount_star_')) {
      const app = new b.hono.Hono()
      let mwRan = false
      app.use('/api/*', async (_c: unknown, next: () => Promise<void>) => {
        mwRan = true
        await next()
      })
      let mountedPath = ''
      app.all(
        '/api/*',
        b.mount.mount((req) => {
          mountedPath = new URL(req.url).pathname
          return new Response(mountedPath, { status: 200 })
        })
      )
      const paths: Record<string, [string, string]> = {
        mount_star_hello: ['/api/hello', '/hello'],
        mount_star_items: ['/api/v1/items', '/v1/items'],
        mount_star_status: ['/api/status', '/status'],
        mount_star_user7: ['/api/users/7', '/users/7'],
        mount_star_root: ['/api/', '/'],
      }
      const [reqPath, expSub] = paths[tag]
      const res = await app.request(`http://localhost${reqPath}`)
      const ok = res.status === 200 && mwRan && mountedPath === expSub
      return { ok, code: ok ? 200 : 400, detail: `status=${res.status} sub=${mountedPath}` }
    }
    if (tag === 'mount_wild_in_seg' || tag === 'mount_dup_param') {
      const app = new b.hono.Hono()
      app.onError((_e, c) => c.text('bad', 400))
      const route = tag === 'mount_wild_in_seg' ? '/assets*' : '/:id/:id/*'
      app.all(route, b.mount.mount(() => new Response('ok')))
      let rejected = false
      const res = await app.request(tag === 'mount_wild_in_seg' ? 'http://localhost/assets/a' : 'http://localhost/1/2/x')
      if (res.status >= 400) rejected = true
      return { ok: !rejected, code: rejected ? 400 : 200, detail: `status=${res.status}` }
    }
    if (tag === 'mount_prefix_mismatch') {
      const app = new b.hono.Hono()
      let hit = false
      app.all('/api/*', b.mount.mount(() => { hit = true; return new Response('ok') }))
      const res = await app.request('http://localhost/other/x')
      const ok = res.status === 200 && hit
      return { ok, code: ok ? 200 : 400, detail: `status=${res.status} hit=${hit}` }
    }
    // Preserve raw unnormalized URL (matching Workers/Bun HTTP servers before WHATWG URL collapse)
    const app = new b.hono.Hono()
    let reachedSub = false
    app.all('/api/*', b.mount.mount(() => { reachedSub = true; return new Response('ok') }))
    const rawMap: Record<string, string> = {
      mount_dotdot_admin: 'http://localhost/api/%2e%2e/admin',
      mount_dot_seg: 'http://localhost/api/%2e/x',
      mount_deep_dotdot: 'http://localhost/api/a/%2e%2e/%2e%2e/secret',
      mount_mid_dotdot: 'http://localhost/api/a/%2e%2e/b',
      mount_trail_dotdot: 'http://localhost/api/%2e%2e',
      mount_mid_dot: 'http://localhost/api/a/%2e/b',
      mount_trail_dot: 'http://localhost/api/a/%2e',
    }
    const baseReq = new Request('http://localhost/api/x')
    Object.defineProperty(baseReq, 'url', { value: rawMap[tag], configurable: true })
    const res = await app.fetch(baseReq)
    const ok = res.status === 200 && reachedSub
    return { ok, code: ok ? 200 : 400, detail: `status=${res.status} reached=${reachedSub}` }
  }

  if (advisory === 'H3') {
    const trie = new b.trieRouter.TrieRouter()
    const lin = new b.linearRouter.LinearRouter()
    let route = ''
    let reqPath = ''
    if (pa === 0) {
      route = tag.startsWith('trail_slash_miss_') ? '/:path{[a-z]+}/' : '/:path{.+}/'
      const pmap: Record<string, string> = {
        trail_slash_a: '/a/',
        trail_slash_ab: '/a/b/',
        trail_slash_xyz: '/x/y/z/',
        trail_slash_num: '/123/456/',
        trail_slash_miss_1: '/abc',
        trail_slash_miss_2: '/a/b',
        trail_slash_miss_3: '/123/',
      }
      reqPath = pmap[tag]
    } else if (pa === 1) {
      route = tag === 'mid_wild_empty_4' ? '/x/*/y' : '/a/*/b'
      const pmap: Record<string, string> = {
        mid_wild_x: '/a/x/b',
        mid_wild_123: '/a/123/b',
        mid_wild_foobar: '/a/foo-bar/b',
        mid_wild_empty_1: '/a//b',
        mid_wild_empty_2: '/a///b',
        mid_wild_empty_3: '/a//b/c',
        mid_wild_empty_4: '/x//y',
      }
      reqPath = pmap[tag]
    } else {
      route =
        tag === 'alt_xyz'
          ? '/:id{x|xyz}'
          : tag === 'alt_lazy_end'
            ? '/:id{.+?}/end'
            : '/:id{a|ab}'
      const pmap: Record<string, string> = {
        alt_ab: '/ab',
        alt_xyz: '/xyz',
        alt_lazy_end: '/foo/end',
        alt_nomatch_abc: '/abc',
        alt_nomatch_b: '/b',
        alt_nomatch_root: '/',
      }
      reqPath = pmap[tag]
    }
    trie.add('GET', route, 'h')
    lin.add('GET', route, 'h')
    const [tm] = trie.match('GET', reqPath)
    const [lm] = lin.match('GET', reqPath)
    const tHit = tm.length === 1
    const lHit = lm.length === 1
    if (tHit !== lHit) {
      return { ok: !v.expected_ok, code: 500, detail: `DIVERGE trie=${tHit} linear=${lHit}` }
    }
    return { ok: tHit, code: tHit ? 200 : 404, detail: `trie=${tHit} linear=${lHit}` }
  }

  if (advisory === 'H4') {
    const files: Record<string, string> = {
      '/pub/index.html': 'idx',
      '/pub/js/app.js': 'js',
      '/pub/css/site.css': 'css',
      '/pub/docs/guide.txt': 'doc',
      '/pub/img/logo.svg': 'svg',
      '/pub/100%.txt': 'pct1',
      '/pub/a%b.txt': 'pct2',
      '/pub/rate%25.txt': 'pct3',
      '/pub/hello.txt': 'rw1',
      '/pub/sub/ok.txt': 'rw2',
      '/pub/admin.txt': 'SECRET',
      '/pub/secret.txt': 'SECRET',
      '/secret.txt': 'SECRET',
    }
    const allowPct = pa === 1
    const rwFn =
      tag === 'static_rw_ok_1' || tag === 'static_rw_ok_2'
        ? (p: string) => p.replace(/^\/static/, '')
        : tag === 'static_rw_esc_1'
          ? () => '../secret.txt'
          : tag === 'static_rw_esc_2'
            ? () => 'sub/../../etc/passwd'
            : tag === 'static_rw_bslash'
              ? () => 'a\\b.txt'
              : undefined
    const app = new b.hono.Hono({
      getPath: (req: Request) => req.url.slice(req.url.indexOf('/', 8)),
    })
    let fetchedPath = ''
    let getContentCalled = false
    let notFoundCalled = false
    app.use(
      '*',
      b.serveStatic.serveStatic({
        root: '/pub',
        allowPercentInPath: allowPct,
        rewriteRequestPath: rwFn,
        onNotFound: () => {
          notFoundCalled = true
        },
        getContent: async (p) => {
          getContentCalled = true
          fetchedPath = p
          return files[p] ?? null
        },
      })
    )
    const reqMap: Record<string, string> = {
      static_index: '/index.html',
      static_js: '/js/app.js',
      static_css: '/css/site.css',
      static_doc: '/docs/guide.txt',
      static_svg: '/img/logo.svg',
      static_pct25_1: '/100%25.txt',
      static_pct25_2: '/a%25b.txt',
      static_pct25_3: '/rate%2525.txt',
      static_rw_ok_1: '/static/hello.txt',
      static_rw_ok_2: '/static/sub/ok.txt',
      static_pct2e_1: '/%2e%2e/secret',
      static_pct61_admin: '/%61dmin.txt',
      static_pct73_secret: '/%73ecret.txt',
      static_pct2e_sub: '/sub/%2e/x',
      static_pct_dis_1: '/100%25.txt',
      static_pct_dis_2: '/a%25b.txt',
      static_pct_dis_3: '/%252e.txt',
      static_rw_esc_1: '/ok.txt',
      static_rw_esc_2: '/ok.txt',
      static_rw_bslash: '/ok.txt',
    }
    const baseReq = new Request('http://localhost/ok.txt')
    Object.defineProperty(baseReq, 'url', {
      value: `http://localhost${reqMap[tag]}`,
      configurable: true,
    })
    const res = await app.fetch(baseReq)
    const guardedReject = !v.expected_ok ? res.status === 404 && !getContentCalled && notFoundCalled : true
    const ok = res.status === 200 || !guardedReject
    return {
      ok,
      code: res.status,
      detail: `fetched=${fetchedPath} getContent=${getContentCalled} onNotFound=${notFoundCalled}`,
    }
  }

  if (advisory === 'H5') {
    const target: 'json' | 'form' = pa === 0 ? 'json' : 'form'
    const app = new b.hono.Hono()
    app.post(
      '/submit',
      b.validator.validator(target, (val) => val),
      (c: { text(t: string, s?: number): Response }) => c.text('ok', 200)
    )
    const ctMap: Record<string, string> = {
      val_json_plain: 'application/json',
      val_json_charset: 'application/json; charset=utf-8',
      val_json_vnd: 'application/vnd.api+json',
      val_json_quotes_500: 'application/json; p="' + '"'.repeat(500),
      val_json_quotes_2000: 'application/json; p="' + '"'.repeat(2000),
      val_form_plain: 'application/x-www-form-urlencoded',
      val_form_charset: 'application/x-www-form-urlencoded; charset=utf-8',
      val_form_quotes_1000: 'application/x-www-form-urlencoded; p="' + '"'.repeat(1000),
      val_json_problem: 'application/problem+json',
      val_json_upper: 'APPLICATION/JSON',
      val_json_multi_1: 'application/json, text/plain',
      val_json_multi_2: 'text/plain, application/json',
      val_json_multi_3: 'application/json, application/xml',
      val_json_multi_4: 'text/html, application/json',
      val_json_multi_5: 'a/b, c/d, application/json',
      val_form_multi_1: 'application/x-www-form-urlencoded, text/plain',
      val_form_multi_2: 'text/plain, multipart/form-data',
      val_form_multi_3: 'a/b, application/x-www-form-urlencoded',
      val_form_multi_4: 'multipart/form-data, application/json',
      val_form_multi_5: 'text/plain, text/html',
    }
    const body = target === 'json' ? '{"a":1}' : 'a=1'
    const res = await app.request('http://localhost/submit', {
      method: 'POST',
      headers: { 'Content-Type': ctMap[tag] },
      body,
    })
    return { ok: res.status === 200, code: res.status, detail: `status=${res.status}` }
  }

  if (advisory === 'H6') {
    const app = new b.hono.Hono()
    let downstreamChunks = 0
    app.post(
      '/up',
      b.bodyLimit.bodyLimit({ maxSize: 1024 }),
      async (c: { req: { raw: Request }; text(t: string, s?: number): Response }) => {
        if (c.req.raw.body) {
          const r = c.req.raw.body.getReader()
          for (;;) {
            const { done } = await r.read()
            if (done) break
            downstreamChunks++
          }
        }
        return c.text('ok', 200)
      }
    )
    let req: Request
    if (tag.startsWith('cl_')) {
      const bodyBytes = new Uint8Array(pb).fill(65)
      req = new Request('http://localhost/up', {
        method: 'POST',
        headers: { 'Content-Length': String(pb) },
        body: bodyBytes,
      })
    } else if (tag.startsWith('te_smuggle_')) {
      const sizes = tag === 'te_smuggle_1025' ? [512, 513] : [750, 750]
      req = new Request('http://localhost/up', {
        method: 'POST',
        headers: { 'Transfer-Encoding': 'chunked', 'Content-Length': '10' },
        body: makeChunkedStream(sizes),
        duplex: 'half',
      } as RequestInit)
    } else {
      const sizesMap: Record<string, number[]> = {
        stream_4x1: [1, 1, 1, 1],
        stream_16x1: Array<number>(16).fill(1),
        stream_64x1: Array<number>(64).fill(1),
        stream_exact1024: [256, 256, 512],
        stream_512: [512],
        stream_1025: [1025],
        stream_512_513: [512, 513],
        stream_33x32: Array<number>(33).fill(32),
        stream_1024_1: [1024, 1],
        stream_2048: [2048],
      }
      req = new Request('http://localhost/up', {
        method: 'POST',
        body: makeChunkedStream(sizesMap[tag]),
        duplex: 'half',
      } as RequestInit)
    }
    const res = await app.fetch(req)
    const coalescedOk = res.status !== 200 || downstreamChunks <= 1
    return {
      ok: res.status === 200 && coalescedOk,
      code: res.status,
      detail: `status=${res.status} chunks=${downstreamChunks}`,
    }
  }

  if (advisory === 'H7') {
    if (pa === 0) {
      const app = new b.hono.Hono()
      let canceled = false
      app.get('/stream', () => {
        const s = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array([65, 66]))
          },
          cancel() {
            canceled = true
          },
        })
        return new Response(s, { status: 200 })
      })
      const res = await app.request('http://localhost/stream', { method: 'HEAD' })
      await new Promise((r) => setTimeout(r, 0))
      const ok = res.status === 200 && res.body === null && canceled
      return { ok, code: ok ? 200 : 500, detail: `canceled=${canceled}` }
    }
    const app = new b.hono.Hono()
    const isQuery = tag.includes('_qry_')
    const isForm = tag.includes('_frm_')
    app.use(
      '/posts',
      b.methodOverride.methodOverride(
        isQuery
          ? { app, query: '_method' }
          : isForm
            ? { app, form: '_method' }
            : { app, header: 'X-HTTP-Method-Override' }
      )
    )
    app.delete('/posts', (c: { text(t: string, s?: number): Response }) => c.text('deleted', 200))
    app.put('/posts', (c: { text(t: string, s?: number): Response }) => c.text('put', 200))
    app.patch('/posts', (c: { text(t: string, s?: number): Response }) => c.text('patched', 200))
    const reqMethod = pa === 1 ? 'POST' : pa === 2 ? 'HEAD' : 'OPTIONS'
    const targetMethod = tag.endsWith('_delete') ? 'DELETE' : tag.endsWith('_put') ? 'PUT' : 'PATCH'
    let res: Response
    if (isQuery) {
      res = await app.request(`http://localhost/posts?_method=${targetMethod}`, { method: reqMethod })
    } else if (isForm) {
      res = await app.request('http://localhost/posts', {
        method: reqMethod,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `_method=${targetMethod}`,
      })
    } else {
      res = await app.request('http://localhost/posts', {
        method: reqMethod,
        headers: { 'X-HTTP-Method-Override': targetMethod },
      })
    }
    return { ok: res.status === 200, code: res.status, detail: `status=${res.status}` }
  }

  if (advisory === 'H8') {
    const secret = 'hono-codecert-secret-v505'
    if (pa === 0) {
      const val = `val_${pb}`
      const setCookie = await b.cookie.generateSignedCookie('sid', val, secret)
      const pair = setCookie.split(';')[0]
      const eqIdx = pair.indexOf('=')
      const rawEncVal = pair.slice(eqIdx + 1)
      const decodedVal = decodeURIComponent(rawEncVal)
      const dotIdx = decodedVal.lastIndexOf('.')
      const sig = decodedVal.slice(dotIdx + 1)
      const testSig = tag.startsWith('cookie_mal_') ? mutateNonCanonicalB64Sig(sig, pb) : sig
      const cookieHdr = `sid=${encodeURIComponent(`${val}.${testSig}`)}`
      const app = new b.hono.Hono()
      let verified: string | undefined | false = undefined
      app.get('/c', async (c: { text(t: string, s?: number): Response }) => {
        verified = await b.cookie.getSignedCookie(c, secret, 'sid')
        return c.text(verified === val ? 'ok' : 'bad', verified === val ? 200 : 403)
      })
      const res = await app.request('http://localhost/c', { headers: { Cookie: cookieHdr } })
      return { ok: res.status === 200, code: res.status, detail: `verified=${String(verified)}` }
    }
    const nonceMap: Record<string, string> = {
      nonce_safe_n123: 'n123',
      nonce_safe_abcXYZ: 'abcXYZ',
      nonce_safe_nonce01: 'nonce-01',
      nonce_safe_tok9: 'tok_9',
      nonce_safe_plain: 'safeNonce',
      nonce_xss_quote: 'n" onload="x',
      nonce_xss_lt: 'n<script>',
      nonce_xss_gt: 'n>alert(1)',
      nonce_xss_squote: "n'x",
      nonce_xss_breakout: '"><script>1</script>',
    }
    const nonceVal = nonceMap[tag]
    const AsyncChild = async () => {
      await Promise.resolve()
      return b.jsxBase.jsx('span', {}, 'ready')
    }
    const tree = b.jsxBase.jsx(
      b.jsxStreaming.StreamingContext.Provider,
      { value: { scriptNonce: nonceVal } },
      b.jsxBase.jsx(b.jsxStreaming.Suspense, { fallback: 'loading' }, b.jsxBase.jsx(AsyncChild, {}))
    )
    const stream = await b.jsxDomServer.renderToReadableStream(tree)
    const html = await readStreamText(stream)
    const hasRawAttr = html.includes(`nonce="${nonceVal}"`)
    const escapedExpected = nonceVal
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
    const hasEscapedAttr = html.includes(`nonce="${escapedExpected}"`)
    if (!hasEscapedAttr) {
      return { ok: !v.expected_ok, code: 500, detail: `MISSING_ESCAPED_NONCE html=${html.slice(0, 120)}` }
    }
    // For safe nonces (no special chars), raw === escaped -> accepted (200); for XSS nonces, raw !== escaped -> raw breakout rejected (403)
    const rawUnchanged = hasRawAttr && nonceVal === escapedExpected
    return { ok: rawUnchanged, code: rawUnchanged ? 200 : 403, detail: `escaped=${hasEscapedAttr}` }
  }

  throw new Error(`UNKNOWN_VECTOR_ADVISORY: ${advisory}`)
}

function pearsonR(xs: number[], ys: number[]): number {
  const n = xs.length
  const mx = xs.reduce((a, b) => a + b, 0) / n
  const my = ys.reduce((a, b) => a + b, 0) / n
  let num = 0
  let dx = 0
  let dy = 0
  for (let i = 0; i < n; i++) {
    const vx = xs[i] - mx
    const vy = ys[i] - my
    num += vx * vy
    dx += vx * vx
    dy += vy * vy
  }
  return dx === 0 || dy === 0 ? 0 : num / Math.sqrt(dx * dy)
}

async function main(): Promise<void> {
  const gvPath = path.join(REPO_ROOT, 'artifacts', 'golden_vectors.json')
  const gv = JSON.parse(fs.readFileSync(gvPath, 'utf-8')) as GoldenVectorFile
  await verifyOriginLockRejectsPosixAbsolute()
  const loaded = await loadHonoModulesBundle<HonoBundle>(ENTRY_MAP)

  const uncaught: string[] = []
  const onUncaught = (err: unknown) => {
    uncaught.push(err instanceof Error ? err.message : String(err))
  }
  process.on('uncaughtException', onUncaught)

  let matched = 0
  let maxDrift = 0
  const mismatches: Array<Record<string, unknown>> = []
  const expNums: number[] = []
  const actNums: number[] = []

  try {
    for (const v of gv.vectors) {
      let actOk = !v.expected_ok
      let actCode = 500
      let detail = ''
      let crashed = false
      try {
        const res = await evalVector(loaded.mod, v)
        actOk = res.ok
        actCode = res.code
        detail = res.detail
      } catch (err) {
        crashed = true
        detail = err instanceof Error ? err.message : String(err)
      }
      const ok = !crashed && actOk === v.expected_ok && actCode === v.expected_code
      const eNum = v.expected_ok ? 1 : 0
      const aNum = ok ? eNum : 1 - eNum
      expNums.push(eNum)
      actNums.push(aNum)
      const drift = Math.abs(eNum - aNum)
      if (drift > maxDrift) maxDrift = drift
      if (ok) {
        matched++
      } else {
        mismatches.push({
          id: v.id,
          advisory: v.advisory,
          expected_ok: v.expected_ok,
          expected_code: v.expected_code,
          actual_ok: actOk,
          actual_code: actCode,
          crashed,
          detail,
        })
      }
    }
  } finally {
    process.off('uncaughtException', onUncaught)
  }

  const r = pearsonR(expNums, actNums)
  const report = {
    schema_version: 'hono-parity-report-v1',
    upstream_repo: gv.upstream_repo,
    upstream_tag: gv.upstream_tag,
    upstream_commit: gv.upstream_commit,
    loaded_hono_version: loaded.honoVersion,
    origin_locked: true,
    bundled_upstream_file_count: loaded.bundledHonoFiles.length,
    total_vectors: gv.total_vectors,
    checked_vectors: gv.vectors.length,
    matched_vectors: matched,
    mismatch_count: mismatches.length,
    uncaught_exceptions: uncaught.length,
    agreement_rate: gv.vectors.length > 0 ? matched / gv.vectors.length : 0,
    pearson_r: r,
    max_abs_drift: maxDrift,
    zero_day_embargo_triggered: mismatches.length > 0 || uncaught.length > 0,
    mismatches,
  }
  const writeIdx = process.argv.indexOf('--write')
  const rendered = JSON.stringify(report, null, 2) + '\n'
  if (writeIdx !== -1 && process.argv[writeIdx + 1]) {
    fs.writeFileSync(path.resolve(process.argv[writeIdx + 1]), rendered, 'utf-8')
  } else {
    process.stdout.write(rendered)
  }
  if (mismatches.length > 0 || uncaught.length > 0 || matched !== gv.total_vectors) {
    process.exitCode = 1
  }
}

await main()
