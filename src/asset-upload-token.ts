import { z } from 'zod'
import { readJson } from './events/ans-bridge'

const PAGES_POSTS = new Set([
  '/pages/assets/check-missing',
  '/pages/assets/upload',
  '/pages/assets/upsert-hashes'
])
const WORKERS_POST = /^\/accounts\/([0-9a-f]{32})\/workers\/assets\/upload$/i
const PAGES_MINT = /^\/accounts\/([0-9a-f]{32})\/pages\/projects\/([^/]+)\/upload-token$/i
const WORKERS_MINT =
  /^\/accounts\/([0-9a-f]{32})\/workers\/(?:dispatch\/namespaces\/([^/]+)\/)?scripts\/([^/]+)\/assets-upload-session$/i
const PREFIX = 'mcpau1.'
const MAX_HANDLE_LENGTH = 32_768
const MAX_MINT_RESPONSE_BYTES = 8 * 1024 * 1024
const GCM_IV_BYTES = 12
const GCM_TAG_BYTES = 16
const MIN_SEALED_BYTES = GCM_IV_BYTES + GCM_TAG_BYTES + 1

/** Credential-bearing headers stripped from proxied Cloudflare API requests. */
export const STRIPPED_AUTH_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  'x-auth-email',
  'x-auth-key',
  'x-auth-user-service-key',
  'cf-access-client-id',
  'cf-access-client-secret'
])

/** Headers permitted on asset mint and upload requests besides proxy-supplied Authorization. */
export const ALLOWED_ASSET_HEADERS: ReadonlySet<string> = new Set(['content-type', 'accept'])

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
const MintFailureResponse = z.looseObject({
  success: z.literal(false),
  result: z.null().optional()
})
const JwtExpiry = z.object({ exp: z.number().finite() })

function normalizeSegments(path: string): Array<string> | undefined {
  let decoded: string
  try {
    decoded = decodeURIComponent(path)
  } catch {
    return undefined
  }
  const normalized = decoded.replaceAll('\\', '/')
  if (normalized === '') {
    return []
  }
  if (!normalized.startsWith('/')) {
    return undefined
  }
  const segments: Array<string> = []
  for (const segment of normalized.split('/')) {
    if (segment === '' || segment === '.') {
      continue
    }
    if (segment === '..') {
      segments.pop()
    } else {
      segments.push(segment)
    }
  }
  return segments
}

function normalizePath(path: string): string | undefined {
  const segments = normalizeSegments(path)
  if (!segments) {
    return undefined
  }
  return segments.length === 0 ? '' : `/${segments.join('/')}`
}

function encodePathSegment(segment: string): string {
  return encodeURIComponent(segment).replaceAll(/%[0-9A-F]{2}/g, (hex) => {
    const char = String.fromCharCode(Number.parseInt(hex.slice(1), 16))
    return /^[!$&'()*+,;=:@]$/.test(char) ? char : hex
  })
}

/**
 * Decode and resolve dot-segments on `pathname` and verify it stays within `basePath`.
 * Returns the canonicalized path relative to `basePath` (with segments re-encoded so downstream
 * single-pass decoding never double-decodes `%`), or `undefined` if unreadable or outside `basePath`.
 */
export function canonicalApiPath(pathname: string, basePath: string): string | undefined {
  const baseSegments = normalizeSegments(basePath)
  const resolved = normalizeSegments(pathname)
  if (
    !baseSegments ||
    !resolved ||
    resolved.length < baseSegments.length ||
    !baseSegments.every((segment, index) => resolved[index] === segment)
  ) {
    return undefined
  }
  const remainder = resolved.slice(baseSegments.length)
  return remainder.length === 0 ? '' : `/${remainder.map(encodePathSegment).join('/')}`
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let index = 0; index < bytes.length; index += 32_768) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 32_768))
  }
  return btoa(binary)
}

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

type Scope = { product: 'workers' | 'pages'; account?: string; path: string }
export type Issuer = { product: 'workers' | 'pages'; account: string; path: string }
export type UploadContext = {
  secret: string
  credential: string
  resource: string
  account?: string
}
export type UploadAuthorization = { token?: string; path: string }

export function assetUploadIssuer(method: string, path: string): Issuer | undefined {
  const normalized = normalizePath(path)
  if (!normalized) {
    return undefined
  }
  const upperMethod = method.toUpperCase()
  const pages = upperMethod === 'GET' && PAGES_MINT.exec(normalized)
  if (pages) {
    const account = pages[1].toLowerCase()
    return {
      product: 'pages',
      account,
      path: `/accounts/${account}/pages/projects/${encodeURIComponent(pages[2])}/upload-token`
    }
  }
  const workers = upperMethod === 'POST' && WORKERS_MINT.exec(normalized)
  if (workers) {
    const account = workers[1].toLowerCase()
    const namespace = workers[2]
    const script = encodeURIComponent(workers[3])
    return {
      product: 'workers',
      account,
      path: `/accounts/${account}/workers/${namespace ? `dispatch/namespaces/${encodeURIComponent(namespace)}/` : ''}scripts/${script}/assets-upload-session`
    }
  }
  return undefined
}

function uploadScope(path: string): Scope | undefined {
  const normalized = normalizePath(path)
  if (!normalized) {
    return undefined
  }
  const lower = normalized.toLowerCase()
  if (PAGES_POSTS.has(lower)) {
    return { product: 'pages', path: lower }
  }
  const workers = WORKERS_POST.exec(normalized)
  if (workers) {
    const account = workers[1].toLowerCase()
    return { product: 'workers', account, path: `/accounts/${account}/workers/assets/upload` }
  }
  return undefined
}

async function handleKey(
  { secret, credential, resource }: UploadContext,
  product: Scope['product']
) {
  if (!secret || secret.length < 32 || !credential || !resource) {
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
      info: encoder.encode(JSON.stringify([resource, product, credential]))
    },
    key,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

export async function bindAssetUploadResponse(
  response: Response,
  issuer: Pick<Issuer, 'product' | 'account'>,
  context: UploadContext,
  now = Date.now()
): Promise<Response> {
  if (response.status < 200 || response.status >= 300) {
    return response
  }
  const issuerAccount = issuer.account.toLowerCase()
  const contextAccount = context.account?.toLowerCase()
  if (contextAccount && contextAccount !== issuerAccount) {
    throw new Error('Asset upload account does not match the active account')
  }
  let body: unknown
  try {
    body = await readJson(response, MAX_MINT_RESPONSE_BYTES)
  } catch {
    throw new Error('Unexpected asset upload session response')
  }
  const headers = new Headers(response.headers)
  for (const name of [
    'Content-Length',
    'Content-Encoding',
    'Content-Type',
    'ETag',
    'Content-MD5',
    'Digest'
  ]) {
    headers.delete(name)
  }
  headers.set('Cache-Control', 'no-store')
  const init = { status: response.status, headers }
  if (MintFailureResponse.safeParse(body).success) {
    return Response.json(body, init)
  }
  const mint = MintResponse.safeParse(body)
  if (!mint.success || (issuer.product === 'workers' && !mint.data.result.buckets)) {
    throw new Error('Unexpected asset upload session response')
  }
  if (
    issuer.product === 'workers' &&
    mint.data.result.buckets?.every((bucket) => bucket.length === 0)
  ) {
    return Response.json(body, init)
  }
  const iv = crypto.getRandomValues(new Uint8Array(GCM_IV_BYTES))
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    await handleKey(context, issuer.product),
    new TextEncoder().encode(
      JSON.stringify({
        token: mint.data.result.jwt,
        account: issuerAccount,
        expiresAt: grantExpiry(mint.data.result.jwt, now)
      })
    )
  )
  const bytes = new Uint8Array(iv.length + ciphertext.byteLength)
  bytes.set(iv)
  bytes.set(new Uint8Array(ciphertext), iv.length)
  const handle = PREFIX + encodeBase64(bytes)
  if (handle.length > MAX_HANDLE_LENGTH) {
    throw new Error('Asset upload handle exceeds size limit')
  }
  mint.data.result.jwt = handle
  return Response.json(mint.data, init)
}

export async function assetUploadAuthorization(
  request: Request,
  path: string,
  context: UploadContext,
  now = Date.now()
): Promise<UploadAuthorization | undefined> {
  const scope = request.method.toUpperCase() === 'POST' ? uploadScope(path) : undefined
  if (!scope) {
    return undefined
  }
  const match = /^Bearer (\S+)$/i.exec(request.headers.get('authorization') ?? '')
  const token = match?.[1]
  const encoded = token?.startsWith(PREFIX) ? token.slice(PREFIX.length) : undefined
  if (
    !token ||
    !encoded ||
    token.length > MAX_HANDLE_LENGTH ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)
  ) {
    return { path: scope.path }
  }
  try {
    const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0))
    if (bytes.length < MIN_SEALED_BYTES) {
      return { path: scope.path }
    }
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.subarray(0, GCM_IV_BYTES) },
      await handleKey(context, scope.product),
      bytes.subarray(GCM_IV_BYTES)
    )
    const grant = Grant.parse(JSON.parse(new TextDecoder().decode(plaintext)))
    const grantAccount = grant.account.toLowerCase()
    const contextAccount = context.account?.toLowerCase()
    return grant.expiresAt > now &&
      (!scope.account || scope.account === grantAccount) &&
      (!contextAccount || contextAccount === grantAccount)
      ? { token: grant.token, path: scope.path }
      : { path: scope.path }
  } catch {
    return { path: scope.path }
  }
}
