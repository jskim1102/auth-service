// Demo API client for the auth-service. The pages (phase8.ckpt4) consume these
// against the live backend: login/signup/reset handle responses, OAuthCallback
// exchanges the one-time code, Me reads the profile. Signatures are locked from
// specs/spec.md + tasks.md.
//
// API base: defaults to same-origin "/auth" (nginx proxies /auth/* to BACKEND_PORT).
// Override with VITE_API_BASE only for direct-to-backend (e.g. http://localhost:8003).

const BASE = (import.meta.env.VITE_API_BASE ?? '').replace(/\/$/, '')

async function post(path, body, headers = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    credentials: 'include', // refresh cookie is httpOnly (spec F4/F5)
    body: JSON.stringify(body),
  })
  return res
}

async function get(path, token) {
  const res = await fetch(`${BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    credentials: 'include',
  })
  return res
}

// POST /auth/signup {username,email,password} -> 201
export const signup = (username, email, password) =>
  post('/auth/signup', { username, email, password })

// Signup/reset 422 with {detail: {code}} = password rejected by policy.
// Length/format errors use an array detail, so this returns undefined for them.
const PASSWORD_REJECTIONS = {
  password_breached: '유출된 적이 있는 비밀번호예요. 다른 비밀번호를 사용하세요.',
  password_contains_identity: '비밀번호에 아이디나 이메일 앞부분을 넣을 수 없어요.',
}
export async function passwordRejection(res) {
  const body = await res.json().catch(() => null)
  return PASSWORD_REJECTIONS[body?.detail?.code]
}

export const refreshAccess = () => post('/auth/token/refresh', {})
export const verifyEmail = (token, access) =>
  post('/auth/email/verify', { token }, { Authorization: `Bearer ${access}` })
export const resendVerification = (email) => post('/auth/email/verify/resend', { email })

// POST /auth/login {identifier,password} -> {access_token} (+ refresh httpOnly cookie)
// verification_token (mail link) verifies the email in the same request; 400 = unusable token
// (an already verified account signs in regardless of the token).
// 403 {detail: {code: email_not_verified}} = right password, email not verified yet.
export const login = (identifier, password, verification_token) =>
  post('/auth/login', { identifier, password, verification_token })

// POST /auth/logout -> 204 (revokes refresh)
export const logout = () => post('/auth/logout', {})

// POST /auth/password/reset-request {identifier} -> 202 (masked-email hint when an
// emailed account matches, else generic). identifier = username OR email (#31).
export const requestPasswordReset = (identifier) =>
  post('/auth/password/reset-request', { identifier })

// POST /auth/password/reset {token,new_password} -> 204
export const resetPassword = (token, new_password) =>
  post('/auth/password/reset', { token, new_password })

// POST /auth/username/find {email} -> 202 (always; identical generic body). If an
// account with that email has a username, it's emailed there — never in the response.
export const findUsername = (email) => post('/auth/username/find', { email })

// GET /auth/me (Bearer) -> {id,email,username,identities}
export const me = (token) => get('/auth/me', token)

// SNS login: full-page redirect to the provider consent screen.
// GET /auth/oauth/{provider}/authorize -> 302 to provider (state + PKCE).
export const oauthAuthorizeUrl = (provider) => `${BASE}/auth/oauth/${provider}/authorize`

// After the callback redirects back to /auth/callback?code=..., exchange the
// short-lived single-use code for tokens. POST /auth/oauth/exchange {code} ->
// {access_token} (+ refresh httpOnly cookie) (spec F8, dev tasks #68/#69).
export const exchangeOAuthCode = (code) => post('/auth/oauth/exchange', { code })
