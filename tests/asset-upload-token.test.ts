import { describe, expect, it } from 'vitest'
import {
  assetUploadAuthorization,
  assetUploadIssuer,
  bindAssetUploadResponse,
  canonicalApiPath
} from '../src/asset-upload-token'

const account = '0123456789abcdef0123456789abcdef'
const other = '1'.repeat(32)
const resource = 'https://mcp.cloudflare.com/mcp'
const context = {
  account,
  credential: 'mcp-credential',
  resource,
  secret: 'test-secret'.repeat(4)
}
const pages = '/pages/assets/upload'
const workers = `/accounts/${account}/workers/assets/upload`
const now = 1_800_000_000_000
const raw = 'opaque-upstream-token'

function admit(auth?: string, path = pages, identity = context, method = 'POST', time = now) {
  return assetUploadAuthorization(
    new Request('https://example.com', { method, headers: auth ? { authorization: auth } : {} }),
    path,
    identity,
    time
  )
}

async function issue(
  product: 'pages' | 'workers',
  buckets?: string[][],
  jwt = raw,
  status = 200,
  identity = context
) {
  const response = Response.json(
    { success: true, result: { jwt, buckets, other: 'preserved' } },
    { status, headers: { etag: 'original' } }
  )
  const bound = await bindAssetUploadResponse(response, { product, account }, identity, now)
  const body = await bound.json<{ result: { jwt: string; other: string } }>()
  expect(body.result.other).toBe('preserved')
  expect(bound.headers.has('etag')).toBe(false)
  expect(bound.headers.get('cache-control')).toBe('no-store')
  return body.result.jwt
}

describe('asset upload credentials', () => {
  it('forwards the issued Pages credential on each asset endpoint', async () => {
    const handle = await issue('pages')
    expect(handle).not.toContain(raw)
    for (const path of [pages, '/pages/assets/check-missing', '/pages/assets/upsert-hashes']) {
      expect(await admit(`Bearer ${handle}`, path)).toEqual({ token: raw, path })
    }
  })

  it('refuses missing, external, tampered, expired and differently scoped credentials', async () => {
    const handle = await issue('pages')
    const emptyCiphertext = 'Bearer mcpau1.' + btoa('\0'.repeat(28))
    for (const candidate of [
      undefined,
      `Bearer ${raw}`,
      `Bearer ${context.credential}`,
      `Bearer ${handle.slice(0, -8)}`,
      'Bearer mcpau1.short',
      'Bearer mcpau1.AAAA===',
      emptyCiphertext
    ])
      expect(await admit(candidate)).toEqual({ path: pages })
    expect(await admit(`bearer ${handle}`, pages)).toEqual({ token: raw, path: pages })
    const auth = `Bearer ${handle}`
    expect(await admit(auth, workers)).toEqual({ path: workers })
    expect(await admit(auth, pages, { ...context, credential: 'different-credential' })).toEqual({
      path: pages
    })
    expect(
      await admit(auth, pages, { ...context, resource: 'https://staging.mcp.cloudflare.com/mcp' })
    ).toEqual({ path: pages })
    expect(await admit(auth, pages, { ...context, account: other })).toEqual({ path: pages })
    expect(await admit(auth, pages, context, 'POST', now + 3_600_000)).toEqual({ path: pages })
    expect(await admit(auth, pages, context, 'GET')).toBeUndefined()
    expect(await admit(auth, '/user/tokens')).toBeUndefined()
  })

  it('returns the original Workers bearer only for the issuing account; completion is not an upload bearer', async () => {
    const prefixed = 'cfwau_' + raw
    const auth = `Bearer ${await issue('workers', [['hash']], prefixed)}`
    expect(await admit(auth, workers)).toEqual({ token: prefixed, path: workers })
    expect(await admit(auth, workers, { ...context, account: account.toUpperCase() })).toEqual({
      token: prefixed,
      path: workers
    })
    expect(await admit(auth, workers, { ...context, account: other })).toEqual({ path: workers })
    expect(await admit(auth, workers.replace(account, other))).toEqual({
      path: workers.replace(account, other)
    })
    expect(await admit(auth, pages)).toEqual({ path: pages })
    expect(await issue('workers', [], 'completion')).toBe('completion')
    expect(await issue('workers', [[]], 'completion-nested')).toBe('completion-nested')
    expect(await admit('Bearer completion', workers)).toEqual({ path: workers })
    expect(await admit('Bearer completion-nested', workers)).toEqual({ path: workers })
  })

  it('does not extend an earlier expiry advertised by an issued JWT', async () => {
    const token = 'cfwau_header.' + btoa(JSON.stringify({ exp: now / 1000 + 10 })) + '.sig'
    const auth = `Bearer ${await issue('workers', [['hash']], token)}`
    expect(await admit(auth, workers)).toEqual({ token, path: workers })
    expect(await admit(auth, workers, context, 'POST', now + 10_000)).toEqual({ path: workers })
  })

  it('seals any 2xx mint status, handles large tokens, and checks active account at mint time', async () => {
    const handle202 = await issue('pages', undefined, raw, 202)
    expect(handle202.startsWith('mcpau1.')).toBe(true)
    expect(await admit(`Bearer ${handle202}`)).toEqual({ token: raw, path: pages })

    const large = 'x'.repeat(16_384)
    const largeHandle = await issue('pages', undefined, large)
    expect(await admit(`Bearer ${largeHandle}`)).toEqual({ token: large, path: pages })

    const upperContext = { ...context, account: account.toUpperCase() }
    const upperHandle = await issue('pages', undefined, raw, 200, upperContext)
    expect(await admit(`Bearer ${upperHandle}`, pages, upperContext)).toEqual({
      token: raw,
      path: pages
    })

    const mismatch = Response.json({ success: true, result: { jwt: raw } })
    await expect(
      bindAssetUploadResponse(
        mismatch,
        { product: 'pages', account },
        { ...context, account: other }
      )
    ).rejects.toThrow(/active account/)

    const textJson = new Response(JSON.stringify({ success: true, result: { jwt: raw } }), {
      status: 200,
      headers: { 'content-type': 'text/plain' }
    })
    const resealed = await bindAssetUploadResponse(textJson, { product: 'pages', account }, context)
    expect(resealed.headers.get('content-type')).toContain('application/json')

    const apiFailure = Response.json({
      success: false,
      errors: [{ code: 10000, message: 'failed' }],
      messages: [],
      result: null
    })
    const forwardedFailure = await bindAssetUploadResponse(
      apiFailure,
      { product: 'pages', account },
      context
    )
    expect(forwardedFailure.status).toBe(200)
    expect(forwardedFailure.headers.get('cache-control')).toBe('no-store')
    expect(await forwardedFailure.json()).toEqual({
      success: false,
      errors: [{ code: 10000, message: 'failed' }],
      messages: [],
      result: null
    })

    const suspiciousFailure = Response.json({ success: false, result: { jwt: raw } })
    await expect(
      bindAssetUploadResponse(suspiciousFailure, { product: 'pages', account }, context)
    ).rejects.toThrow(/Unexpected asset upload session response/)
  })

  it.each([
    '/pages/assets/upload/extra',
    '/pages/assets',
    `/accounts/${account}/workers/scripts/app/assets-upload-session`,
    `/accounts/${account}/pages/projects/site/upload-token`,
    '/accounts/not-an-id/workers/assets/upload',
    '/user/tokens'
  ])('uses normal connection authentication outside the upload allowlist: %s', async (path) => {
    expect(await admit(`Bearer ${await issue('pages')}`, path)).toBeUndefined()
  })

  it('canonicalizes non-canonical mint and upload paths and rejects traversal outside the API base', async () => {
    const canonicalPages = `/accounts/${account}/pages/projects/demo/upload-token`
    const canonicalWorkers = `/accounts/${account}/workers/scripts/demo/assets-upload-session`
    const canonicalWfp = `/accounts/${account}/workers/dispatch/namespaces/ns/scripts/demo/assets-upload-session`

    for (const variant of [
      canonicalPages,
      `${canonicalPages}/`,
      `//accounts/${account}//pages/projects/demo/upload-token`,
      `/accounts/${account.toUpperCase()}/pages/projects/demo/upload-token`,
      `/accounts/${account}/pages/projects/d%65mo/upload%2Dtoken`,
      `/accounts/${account}/pages/projects/demo/foo/%2e%2e/upload-token`
    ]) {
      expect(assetUploadIssuer('GET', variant)).toEqual({
        product: 'pages',
        account,
        path: canonicalPages
      })
    }

    for (const variant of [
      canonicalWorkers,
      `${canonicalWorkers}/`,
      `//accounts/${account}/workers//scripts/demo/assets%2Dupload-session`,
      `/accounts/${account.toUpperCase()}/workers/scripts/d%65mo/assets-upload-session`
    ]) {
      expect(assetUploadIssuer('POST', variant)).toEqual({
        product: 'workers',
        account,
        path: canonicalWorkers
      })
    }

    expect(assetUploadIssuer('POST', canonicalWfp)).toEqual({
      product: 'workers',
      account,
      path: canonicalWfp
    })
    expect(assetUploadIssuer('POST', canonicalPages)).toBeUndefined()
    expect(assetUploadIssuer('GET', canonicalPages + '/extra')).toBeUndefined()

    const handle = await issue('pages')
    for (const variant of ['/pages/assets/upload/', '//pages/assets/uplo%61d']) {
      expect(await admit(`Bearer ${handle}`, variant)).toEqual({ token: raw, path: pages })
    }

    expect(canonicalApiPath('/client/v4/%2e%2e/other', '/client/v4')).toBeUndefined()
    expect(canonicalApiPath('/client/v4/accounts/%', '/client/v4')).toBeUndefined()
    expect(
      canonicalApiPath(`/client/v4/%2e%2e/%2e%2e/client/v4${canonicalPages}`, '/client/v4')
    ).toBe(canonicalPages)
    expect(
      canonicalApiPath(`/client/v4/accounts/${account}/ai/run/@cf/meta/llama`, '/client/v4')
    ).toBe(`/accounts/${account}/ai/run/@cf/meta/llama`)

    const pctNamespace = `/accounts/${account}/workers/dispatch/namespaces/team%251/scripts/demo/assets-upload-session`
    const pctPath = canonicalApiPath(`/client/v4${pctNamespace}`, '/client/v4')
    expect(pctPath).toBe(pctNamespace)
    expect(assetUploadIssuer('POST', pctPath!)).toEqual({
      product: 'workers',
      account,
      path: pctNamespace
    })

    const pct20Namespace = `/accounts/${account}/workers/dispatch/namespaces/team%2520a/scripts/demo/assets-upload-session`
    const pct20Path = canonicalApiPath(`/client/v4${pct20Namespace}`, '/client/v4')
    expect(pct20Path).toBe(pct20Namespace)
    expect(assetUploadIssuer('POST', pct20Path!)).toEqual({
      product: 'workers',
      account,
      path: pct20Namespace
    })

    const refusal = new Response(null, { status: 403 })
    expect(await bindAssetUploadResponse(refusal, { product: 'pages', account }, context)).toBe(
      refusal
    )
  })
})
