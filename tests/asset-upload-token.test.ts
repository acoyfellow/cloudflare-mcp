import { describe, expect, it } from 'vitest'
import {
  assetUploadAuthorization,
  assetUploadIssuer,
  bindAssetUploadResponse
} from '../src/asset-upload-token'

const account = '0123456789abcdef0123456789abcdef'
const other = '1'.repeat(32)
const context = { account, credential: 'mcp-credential', secret: 'test-secret'.repeat(4) }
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

async function issue(product: 'pages' | 'workers', buckets?: string[][], jwt = raw) {
  const response = Response.json(
    { success: true, result: { jwt, buckets, other: 'preserved' } },
    { headers: { etag: 'original' } }
  )
  const bound = await bindAssetUploadResponse(response, { product, account }, context, now)
  const body = await bound.json<{ result: { jwt: string; other: string } }>()
  expect(body.result.other).toBe('preserved')
  expect(bound.headers.has('etag')).toBe(false)
  return body.result.jwt
}

describe('asset upload credentials', () => {
  it('forwards the issued Pages credential on each asset endpoint', async () => {
    const handle = await issue('pages')
    expect(handle).not.toContain(raw)
    for (const path of [pages, '/pages/assets/check-missing', '/pages/assets/upsert-hashes']) {
      expect(await admit(`Bearer ${handle}`, path)).toEqual({ token: raw })
    }
  })

  it('refuses missing, external, tampered, expired and differently scoped credentials', async () => {
    const handle = await issue('pages')
    for (const candidate of [
      undefined,
      `Bearer ${raw}`,
      `Bearer ${context.credential}`,
      `Bearer ${handle.slice(0, -8)}`
    ])
      expect(await admit(candidate)).toEqual({})
    const auth = `Bearer ${handle}`
    expect(await admit(auth, workers)).toEqual({})
    expect(await admit(auth, pages, { ...context, credential: 'different-credential' })).toEqual({})
    expect(await admit(auth, pages, { ...context, account: other })).toEqual({})
    expect(await admit(auth, pages, context, 'POST', now + 3_600_000)).toEqual({})
    expect(await admit(auth, pages, context, 'GET')).toBeUndefined()
    expect(await admit(auth, '/user/tokens')).toBeUndefined()
  })

  it('returns the original Workers bearer only for the issuing account; completion is not an upload bearer', async () => {
    const prefixed = 'cfwau_' + raw
    const auth = `Bearer ${await issue('workers', [['hash']], prefixed)}`
    expect(await admit(auth, workers)).toEqual({ token: prefixed })
    expect(await admit(auth, workers, { ...context, account: other })).toEqual({})
    expect(await admit(auth, workers.replace(account, other))).toEqual({})
    expect(await admit(auth, pages)).toEqual({})
    expect(await issue('workers', [], 'completion')).toBe('completion')
    expect(await admit('Bearer completion', workers)).toEqual({})
  })

  it('does not extend an earlier expiry advertised by an issued JWT', async () => {
    const token = 'cfwau_header.' + btoa(JSON.stringify({ exp: now / 1000 + 10 })) + '.sig'
    const auth = `Bearer ${await issue('workers', [['hash']], token)}`
    expect(await admit(auth, workers)).toEqual({ token })
    expect(await admit(auth, workers, context, 'POST', now + 10_000)).toEqual({})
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

  it('recognizes only canonical successful mint operations', async () => {
    const path = `/accounts/${account}/pages/projects/demo/upload-token`
    expect(assetUploadIssuer('GET', path)).toEqual({ product: 'pages', account })
    expect(assetUploadIssuer('POST', path)).toBeUndefined()
    expect(assetUploadIssuer('GET', path + '/extra')).toBeUndefined()
    expect(
      assetUploadIssuer(
        'POST',
        `/accounts/${account}/workers/dispatch/namespaces/ns/scripts/demo/assets-upload-session`
      )
    ).toEqual({ product: 'workers', account })
    const refusal = new Response(null, { status: 403 })
    expect(await bindAssetUploadResponse(refusal, { product: 'pages', account }, context)).toBe(
      refusal
    )
  })
})
