import { z } from 'zod'
import { readJson } from './events/ans-bridge'

const PAGES_POSTS = new Set([
  '/pages/assets/check-missing',
  '/pages/assets/upload',
  '/pages/assets/upsert-hashes'
])
const WORKERS_POST = /^\/accounts\/([0-9a-f]{32})\/workers\/assets\/upload$/
const PAGES_MINT = /^\/accounts\/([0-9a-f]{32})\/pages\/projects\/[\w-]+\/upload-token$/
const WORKERS_MINT =
  /^\/accounts\/([0-9a-f]{32})\/workers\/(?:dispatch\/namespaces\/[\w.-]+\/)?scripts\/[\w.-]+\/assets-upload-session$/
const PREFIX = 'mcpau1.'
const MAX_HANDLE_LENGTH = 32_768
const MAX_MINT_RESPONSE_BYTES = 8 * 1024 * 1024
const Grant = z.object({
  token: z.string().min(1).max(16_384),
  account: z.string(),
  expiresAt: z.number()
})
const MintResponse = z.looseObject({
  success: z.literal(true),
  result: z.looseObject({
    jwt: Grant.shape.token,
    buckets: z.array(z.array(z.string())).optional()
  })
})
const JwtExpiry = z.object({ exp: z.number().finite() })

function grantExpiry(token: string, now: number) {
  const ceiling = now + 3_600_000
  const segments = token.split('.')
  if (segments.length === 3) {
    try {
      const claims = JwtExpiry.safeParse(
        JSON.parse(atob(segments[1].replaceAll('-', '+').replaceAll('_', '/')))
      )
      if (claims.success) {
        return Math.min(ceiling, claims.data.exp * 1000)
      }
    } catch {
      return ceiling
    }
  }
  return ceiling
}

type Scope = { product: 'workers' | 'pages'; account?: string }
type Issuer = Required<Scope>
export type UploadContext = { secret: string; credential: string; account?: string }

export function assetUploadIssuer(method: string, path: string): Issuer | undefined {
  const pages = method === 'GET' && PAGES_MINT.exec(path)
  if (pages) {
    return { product: 'pages', account: pages[1] }
  }
  const workers = method === 'POST' && WORKERS_MINT.exec(path)
  if (workers) {
    return { product: 'workers', account: workers[1] }
  }
  return undefined
}

function uploadScope(path: string): Scope | undefined {
  if (PAGES_POSTS.has(path)) {
    return { product: 'pages' }
  }
  const workers = WORKERS_POST.exec(path)
  return workers ? { product: 'workers', account: workers[1] } : undefined
}

async function handleKey({ secret, credential }: UploadContext, product: Scope['product']) {
  if (!secret || secret.length < 32 || !credential) {
    throw new Error('Asset upload credentials are not configured')
  }
  const encoder = new TextEncoder()
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), 'HKDF', false, [
    'deriveKey'
  ])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: encoder.encode('mcp-asset-upload:v1'),
      info: encoder.encode(JSON.stringify([product, credential]))
    },
    key,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

export async function bindAssetUploadResponse(
  response: Response,
  issuer: Issuer,
  context: UploadContext,
  now = Date.now()
): Promise<Response> {
  if (response.status !== 200 && response.status !== 201) {
    return response
  }
  const body = await readJson(response, MAX_MINT_RESPONSE_BYTES)
  const mint = MintResponse.safeParse(body)
  const headers = new Headers(response.headers)
  for (const name of ['Content-Length', 'Content-Encoding', 'ETag', 'Content-MD5', 'Digest']) {
    headers.delete(name)
  }
  headers.set('Cache-Control', 'no-store')
  const init = { status: response.status, headers }
  if (!mint.success || (issuer.product === 'workers' && !mint.data.result.buckets)) {
    throw new Error('Unexpected asset upload session response')
  }
  if (issuer.product === 'workers' && mint.data.result.buckets?.length === 0) {
    return Response.json(body, init)
  }
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    await handleKey(context, issuer.product),
    new TextEncoder().encode(
      JSON.stringify({
        token: mint.data.result.jwt,
        account: issuer.account,
        expiresAt: grantExpiry(mint.data.result.jwt, now)
      })
    )
  )
  const bytes = new Uint8Array(iv.length + ciphertext.byteLength)
  bytes.set(iv)
  bytes.set(new Uint8Array(ciphertext), iv.length)
  mint.data.result.jwt = PREFIX + btoa(String.fromCharCode(...bytes))
  return Response.json(mint.data, init)
}

export async function assetUploadAuthorization(
  request: Request,
  path: string,
  context: UploadContext,
  now = Date.now()
): Promise<{ token?: string } | undefined> {
  const scope = request.method === 'POST' ? uploadScope(path) : undefined
  if (!scope) {
    return undefined
  }
  const match = /^Bearer (\S+)$/.exec(request.headers.get('authorization') ?? '')
  const token = match?.[1]
  if (
    !token?.startsWith(PREFIX) ||
    token.length > MAX_HANDLE_LENGTH ||
    !/^[A-Za-z0-9+/]+=*$/.test(token.slice(PREFIX.length))
  ) {
    return {}
  }
  try {
    const bytes = Uint8Array.from(atob(token.slice(PREFIX.length)), (char) => char.charCodeAt(0))
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.subarray(0, 12) },
      await handleKey(context, scope.product),
      bytes.subarray(12)
    )
    const grant = Grant.parse(JSON.parse(new TextDecoder().decode(plaintext)))
    return grant.expiresAt > now &&
      (!scope.account || scope.account === grant.account) &&
      (!context.account || context.account === grant.account)
      ? { token: grant.token }
      : {}
  } catch {
    return {}
  }
}
