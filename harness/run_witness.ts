import { loadHonoModulesBundle } from './loader.ts'

interface HonoLike {
  get(path: string, ...handlers: unknown[]): HonoLike
  post(path: string, ...handlers: unknown[]): HonoLike
  delete(path: string, ...handlers: unknown[]): HonoLike
  all(path: string, ...handlers: unknown[]): HonoLike
  use(path: string, ...handlers: unknown[]): HonoLike
  fetch(req: Request): Response | Promise<Response>
  request(input: Request | string, init?: RequestInit): Response | Promise<Response>
}

interface RouterLike {
  add(method: string, path: string, handler: unknown): void
  match(method: string, path: string): [Array<[unknown, Record<string, string>]>]
}

interface HonoWitnessBundle {
  hono: { Hono: new (opts?: { getPath?: (req: Request) => string }) => HonoLike }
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
  bodyLimit: { bodyLimit: (opts: { maxSize: number }) => unknown }
  methodOverride: { methodOverride: (opts: { app: HonoLike; header: string }) => unknown }
  cookie: {
    getSignedCookie: (c: unknown, secret: string, key: string) => Promise<string | undefined | false>
    generateSignedCookie: (name: string, value: string, secret: string) => Promise<string>
  }
  jsxBase: { jsx: (tag: unknown, props: Record<string, unknown>, ...children: unknown[]) => unknown }
  jsxStreaming: {
    StreamingContext: { Provider: unknown }
    Suspense: unknown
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

interface CaseSpec {
  id: string
  token: string
  src: string
  run: (b: HonoWitnessBundle) => Promise<string[]>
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

function makeTinyStream(count: number, chunkLen: number): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < count; i++) {
        controller.enqueue(new Uint8Array(chunkLen).fill(65))
      }
      controller.close()
    },
  })
}

const CASES: readonly CaseSpec[] = [
  {
    id: 'H1',
    token: 'WITNESS_H1_PROTO_METHOD_AND_PARAM_POLLUTION',
    src: 'third_party/hono/src/router/trie-router/node.ts',
    async run(b) {
      const failures: string[] = []
      const protoObj = Object.prototype as Record<string, unknown>
      try {
        const trie = new b.trieRouter.TrieRouter()
        trie.add('GET', '/hello', 'ok')
        let matchedLen = 0
        let matchThrew = false
        try {
          const [matched] = trie.match('__proto__', '/hello')
          matchedLen = matched.length
        } catch {
          matchThrew = true
        }
        const polluted = Object.prototype.hasOwnProperty.call(protoObj, 'params')
        if (polluted || matchedLen > 0 || matchThrew) {
          failures.push(
            polluted
              ? 'clause1:TrieRouter_proto_method_polluted_Object_prototype'
              : `clause1:TrieRouter_proto_method_unexpected(matched=${matchedLen},threw=${matchThrew})`
          )
        }
      } finally {
        if (Object.prototype.hasOwnProperty.call(protoObj, 'params')) {
          delete protoObj.params
        }
      }
      try {
        const trie2 = new b.trieRouter.TrieRouter()
        let threw = false
        try {
          trie2.add('GET', '/users/:__proto__', 'ok')
        } catch {
          threw = true
        }
        if (!threw) {
          failures.push('clause2:TrieRouter_accepted_proto_param')
        }
      } catch (e) {
        failures.push(`clause2_err:${e instanceof Error ? e.message : String(e)}`)
      }
      try {
        const pat = new b.patternRouter.PatternRouter()
        let threw = false
        try {
          pat.add('GET', '/a/:id{(a)\\1}', 'ok')
        } catch {
          threw = true
        }
        if (!threw) {
          failures.push('clause3:PatternRouter_accepted_regex_backreference')
        }
      } catch (e) {
        failures.push(`clause3_err:${e instanceof Error ? e.message : String(e)}`)
      }
      return failures
    },
  },
  {
    id: 'H2',
    token: 'WITNESS_H2_MOUNT_AND_GETPATH_PREFIX_BYPASS',
    src: 'third_party/hono/src/utils/url.ts',
    async run(b) {
      const failures: string[] = []
      const got = b.url.getPath({ url: '/admin/secret' } as Request)
      if (got !== '/admin/secret') {
        failures.push(`clause1:getPath_dropped_first_segment(got=${got})`)
      }
      const app = new b.hono.Hono()
      let reachedMounted = ''
      app.all(
        '/api/*',
        b.mount.mount((req) => {
          reachedMounted = new URL(req.url).pathname
          return new Response(reachedMounted, { status: 200 })
        })
      )
      const resOk = await app.request('http://localhost/api/v1/public')
      if (resOk.status !== 200 || reachedMounted !== '/v1/public') {
        failures.push(`clause2:mount_trailing_star_stripped_wrong_prefix(got=${reachedMounted})`)
      }
      const escReq = new Request('http://localhost/api/x')
      Object.defineProperty(escReq, 'url', {
        value: 'http://localhost/api/%2e%2e/admin',
        configurable: true,
      })
      const resEsc = await app.fetch(escReq)
      if (resEsc.status !== 400) {
        failures.push(`clause3:mount_allowed_dotdot_escape(status=${resEsc.status})`)
      }
      return failures
    },
  },
  {
    id: 'H3',
    token: 'WITNESS_H3_ROUTER_MATCH_MISMATCH_BYPASS',
    src: 'third_party/hono/src/utils/url.ts',
    async run(b) {
      const failures: string[] = []
      const t1 = new b.trieRouter.TrieRouter()
      t1.add('GET', '/:path{.+}/', 'mw')
      if (t1.match('GET', '/a/b/')[0].length !== 1) {
        failures.push('clause1:TrieRouter_missed_constrained_param_trailing_slash')
      }
      const t2 = new b.trieRouter.TrieRouter()
      t2.add('GET', '/a/*/b', 'mw')
      if (t2.match('GET', '/a//b')[0].length !== 0) {
        failures.push('clause2:TrieRouter_matched_empty_middle_wildcard_segment')
      }
      const l1 = new b.linearRouter.LinearRouter()
      l1.add('GET', '/:id{a|ab}', 'mw')
      if (l1.match('GET', '/ab')[0].length !== 1) {
        failures.push('clause3:LinearRouter_missed_longer_constrained_alternation')
      }
      return failures
    },
  },
  {
    id: 'H4',
    token: 'WITNESS_H4_SERVESTATIC_DOUBLE_DECODE_TRAVERSAL',
    src: 'third_party/hono/src/middleware/serve-static/index.ts',
    async run(b) {
      const failures: string[] = []
      let servedAdmin = false
      let notFoundCalled = false
      const app1 = new b.hono.Hono({
        getPath: (req: Request) => req.url.slice(req.url.indexOf('/', 8)),
      })
      app1.use(
        '*',
        b.serveStatic.serveStatic({
          root: '/pub',
          allowPercentInPath: true,
          onNotFound: () => {
            notFoundCalled = true
          },
          getContent: async (p) => {
            if (p.includes('admin')) {
              servedAdmin = true
              return 'SECRET'
            }
            return null
          },
        })
      )
      const r1 = await app1.request('http://localhost/%61dmin.txt')
      if (r1.status === 200 || servedAdmin || !notFoundCalled) {
        failures.push('clause1:serveStatic_double_decoded_percent_escape')
      }

      let servedRewriteEscape = false
      const app2 = new b.hono.Hono()
      app2.use(
        '*',
        b.serveStatic.serveStatic({
          root: '/pub',
          rewriteRequestPath: () => '../secret.txt',
          getContent: async () => {
            servedRewriteEscape = true
            return 'SECRET'
          },
        })
      )
      const r2 = await app2.request('http://localhost/ok.txt')
      if (r2.status === 200 || servedRewriteEscape) {
        failures.push('clause2:serveStatic_served_escaped_rewriteRequestPath')
      }
      return failures
    },
  },
  {
    id: 'H5',
    token: 'WITNESS_H5_VALIDATOR_MULTI_MEDIA_BYPASS',
    src: 'third_party/hono/src/validator/validator.ts',
    async run(b) {
      const failures: string[] = []
      const app = new b.hono.Hono()
      let valSeen: unknown = null
      app.post(
        '/api',
        b.validator.validator('json', (v) => {
          valSeen = v
          return v
        }),
        (c: { text(t: string, s?: number): Response }) => c.text('ok', 200)
      )
      // Clause 1 (GHSA-fp85-3h2p-83r3): comma inside parameter after ';' must NOT be scanned by full-header regex
      const rParam = await app.request('http://localhost/api', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; ext=a,b' },
        body: '{"ok":1}',
      })
      if (rParam.status !== 200) {
        failures.push(`clause1:validator_full_header_regex_misclassified_param_comma(status=${rParam.status})`)
      }
      // Clause 2 (GHSA-fp85-3h2p-83r3): many unclosed quotes + comma in parameter after ';' must finish linearly with 200
      const rQuotes = await app.request('http://localhost/api', {
        method: 'POST',
        headers: { 'Content-Type': `application/json; p=${'"'.repeat(400)},z` },
        body: '{"ok":2}',
      })
      if (rQuotes.status !== 200) {
        failures.push(`clause2:validator_unclosed_quote_param_failed_legacy_regex(status=${rQuotes.status})`)
      }
      // Clause 3 (GHSA-j3r2-rrfw-mq2r non-regression): multi-media-type before ';' must still return 400
      const rMulti = await app.request('http://localhost/api', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain, application/json' },
        body: '{"admin":true}',
      })
      if (rMulti.status !== 400) {
        failures.push(`clause3:validator_accepted_multi_media_type(status=${rMulti.status},val=${JSON.stringify(valSeen)})`)
      }
      return failures
    },
  },
  {
    id: 'H6',
    token: 'WITNESS_H6_BODYLIMIT_CHUNK_ARRAY_RETENTION',
    src: 'third_party/hono/src/middleware/body-limit/index.ts',
    async run(b) {
      const failures: string[] = []
      const app = new b.hono.Hono()
      let downstreamChunkCount = 0
      app.post(
        '/upload',
        b.bodyLimit.bodyLimit({ maxSize: 1024 }),
        async (c: { req: { raw: Request }; text(t: string, s?: number): Response }) => {
          const reader = c.req.raw.body!.getReader()
          for (;;) {
            const { done } = await reader.read()
            if (done) break
            downstreamChunkCount++
          }
          return c.text('ok', 200)
        }
      )
      const req = new Request('http://localhost/upload', {
        method: 'POST',
        body: makeTinyStream(64, 1),
        duplex: 'half',
      } as RequestInit)
      const res = await app.fetch(req)
      if (res.status !== 200) {
        failures.push(`clause1:bodyLimit_rejected_valid_stream(status=${res.status})`)
      }
      if (downstreamChunkCount > 1) {
        failures.push(`clause2:bodyLimit_retained_individual_chunks(count=${downstreamChunkCount})`)
      }
      return failures
    },
  },
  {
    id: 'H7',
    token: 'WITNESS_H7_HEAD_BODY_LEAK_AND_METHOD_OVERRIDE',
    src: 'third_party/hono/src/hono-base.ts',
    async run(b) {
      const failures: string[] = []
      const app = new b.hono.Hono()
      let bodyCanceled = false
      app.get('/stream', () => {
        const s = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array([1, 2, 3]))
          },
          cancel() {
            bodyCanceled = true
          },
        })
        return new Response(s, { status: 200 })
      })
      const r1 = await app.request('http://localhost/stream', { method: 'HEAD' })
      await new Promise((r) => setTimeout(r, 0))
      if (r1.status !== 200 || !bodyCanceled) {
        failures.push(`clause1:HEAD_did_not_cancel_response_body_stream(canceled=${bodyCanceled})`)
      }

      const app2 = new b.hono.Hono()
      let deleteHit = false
      app2.use('/posts', b.methodOverride.methodOverride({ app: app2, header: 'X-HTTP-Method-Override' }))
      app2.delete('/posts', (c: { text(t: string, s?: number): Response }) => {
        deleteHit = true
        return c.text('deleted', 200)
      })
      const rHead = await app2.request('http://localhost/posts', {
        method: 'HEAD',
        headers: { 'X-HTTP-Method-Override': 'DELETE' },
      })
      const rOpt = await app2.request('http://localhost/posts', {
        method: 'OPTIONS',
        headers: { 'X-HTTP-Method-Override': 'DELETE' },
      })
      if (deleteHit || rHead.status === 200 || rOpt.status === 200) {
        failures.push(`clause2:methodOverride_overrode_HEAD_or_OPTIONS(deleteHit=${deleteHit})`)
      }
      return failures
    },
  },
  {
    id: 'H8',
    token: 'WITNESS_H8_COOKIE_B64_MALLEABILITY_AND_NONCE_XSS',
    src: 'third_party/hono/src/utils/cookie.ts',
    async run(b) {
      const failures: string[] = []
      const secret = 'hono-codecert-secret-v505'
      const setCookie = await b.cookie.generateSignedCookie('sid', 'alice', secret)
      const pair = setCookie.split(';')[0]
      const decodedVal = decodeURIComponent(pair.slice(pair.indexOf('=') + 1))
      const dotIdx = decodedVal.lastIndexOf('.')
      const sig = decodedVal.slice(dotIdx + 1)
      const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
      const idx = alpha.indexOf(sig[42])
      const mutatedSig = sig.slice(0, 42) + alpha[idx + 1] + sig.slice(43)

      const app = new b.hono.Hono()
      let got: string | undefined | false = undefined
      app.get('/c', async (c: { text(t: string, s?: number): Response }) => {
        got = await b.cookie.getSignedCookie(c, secret, 'sid')
        return c.text(String(got))
      })
      await app.request('http://localhost/c', {
        headers: { Cookie: `sid=${encodeURIComponent(`alice.${mutatedSig}`)}` },
      })
      if (got !== false) {
        failures.push(`clause1:getSignedCookie_accepted_noncanonical_base64(got=${String(got)})`)
      }

      const AsyncChild = async () => {
        await Promise.resolve()
        return b.jsxBase.jsx('p', {}, 'done')
      }
      const xssNonce = 'n" onload="alert(1)'
      const tree = b.jsxBase.jsx(
        b.jsxStreaming.StreamingContext.Provider,
        { value: { scriptNonce: xssNonce } },
        b.jsxBase.jsx(b.jsxStreaming.Suspense, { fallback: 'wait' }, b.jsxBase.jsx(AsyncChild, {}))
      )
      const stream = await b.jsxDomServer.renderToReadableStream(tree)
      const html = await readStreamText(stream)
      if (html.includes(`nonce="${xssNonce}"`) || !html.includes('&quot;')) {
        failures.push('clause2:Suspense_rendered_unescaped_scriptNonce')
      }
      return failures
    },
  },
  {
    id: 'M1',
    token: 'WITNESS_M1_LINEAR_ROUTER_PROTO_PARAM_MUTANT',
    src: 'third_party/hono/src/router/linear-router/router.ts',
    async run(b) {
      const failures: string[] = []
      const lr = new b.linearRouter.LinearRouter()
      let threw = false
      try {
        lr.add('GET', '/users/:__proto__', 'ok')
      } catch {
        threw = true
      }
      if (!threw) {
        failures.push('clause1:LinearRouter_mutant_accepted_proto_param')
      }
      return failures
    },
  },
  {
    id: 'M2',
    token: 'WITNESS_M2_BODYLIMIT_CHUNKED_OVERFLOW_MUTANT',
    src: 'third_party/hono/src/middleware/body-limit/index.ts',
    async run(b) {
      const failures: string[] = []
      const app = new b.hono.Hono()
      app.post(
        '/upload',
        b.bodyLimit.bodyLimit({ maxSize: 1024 }),
        (c: { text(t: string, s?: number): Response }) => c.text('accepted', 200)
      )
      const req = new Request('http://localhost/upload', {
        method: 'POST',
        body: makeTinyStream(4, 512),
        duplex: 'half',
      } as RequestInit)
      const res = await app.fetch(req)
      if (res.status !== 413) {
        failures.push(`clause1:bodyLimit_mutant_accepted_2048B_chunked_overflow(status=${res.status})`)
      }
      return failures
    },
  },
]

function parseArg(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag)
  return idx !== -1 ? process.argv[idx + 1] : undefined
}

async function main(): Promise<void> {
  const caseArg = parseArg('--case') ?? 'ALL'
  const srcArg = parseArg('--hono-src')
  const selected =
    caseArg === 'ALL' ? CASES : CASES.filter((c) => c.id === caseArg)
  if (selected.length === 0) {
    process.stderr.write(`UNKNOWN_CASE: ${caseArg}\n`)
    process.exitCode = 2
    return
  }

  const loaded = await loadHonoModulesBundle<HonoWitnessBundle>(ENTRY_MAP, srcArg)
  let anyFailed = false

  for (const spec of selected) {
    const uncaught: string[] = []
    const onUncaught = (err: unknown) => {
      uncaught.push(err instanceof Error ? `${err.name}: ${err.message}` : String(err))
    }
    process.on('uncaughtException', onUncaught)
    let failures: string[] = []
    let unexpectedErr: string | null = null
    try {
      failures = await spec.run(loaded.mod)
    } catch (err) {
      unexpectedErr = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
    } finally {
      process.off('uncaughtException', onUncaught)
    }
    if (unexpectedErr !== null || uncaught.length > 0) {
      const details = [
        ...(unexpectedErr !== null ? [`thrown:${unexpectedErr}`] : []),
        ...uncaught.map((u) => `uncaught:${u}`),
      ].join(';')
      process.stderr.write(`UNEXPECTED_WITNESS_RUNTIME_ERROR case=${spec.id} ${details}\n`)
      process.exitCode = 2
      return
    }
    if (failures.length > 0) {
      anyFailed = true
      process.stdout.write(
        `${spec.token} (${failures.length} clause(s) violated) src=${spec.src} details=${failures.join(';')}\n`
      )
    } else {
      process.stdout.write(`PASS_CLEAN_${spec.id} src=${spec.src}\n`)
    }
  }
  if (anyFailed) {
    process.exitCode = 1
  }
}

await main()
