import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// Port comes from the project .env (FRONTEND_PORT), one dir up. Never hardcoded —
// the host/compose own the port allocation (RULES §4). No fallback: a missing var
// is a misconfiguration and must fail loud (parity with the F12 env-injection rule),
// not silently boot on a default that would mismatch the compose ${FRONTEND_PORT}:5176 map.
export default defineConfig(({ mode, command }) => {
  const env = loadEnv(mode, '..', '')
  const port = Number(env.FRONTEND_PORT)
  if (!port) {
    throw new Error('FRONTEND_PORT is not set in .env — refusing to guess a port.')
  }
  // Dev: vite replaces the prod nginx (frontend/nginx.conf), so it must reproduce
  // nginx's /auth/* → backend proxy. Without it the SPA's same-origin api.js calls
  // (BASE='') and the SNS <a href="/auth/oauth/..."> hit vite's SPA fallback (200
  // index.html) instead of the backend. The regex key proxies every /auth/* EXCEPT
  // /auth/callback, which the SPA history-fallback serves as index.html so
  // OAuthCallback.jsx can read ?code — matches nginx's `location = /auth/callback`.
  // BACKEND_PORT (and the proxy) are DEV-ONLY: the prod build is static files served by
  // nginx, which owns /auth/* proxying. Requiring BACKEND_PORT at build time would (and
  // did) break the `docker compose` frontend build, whose context is ./frontend and only
  // supplies FRONTEND_PORT. So enforce it + wire the proxy for `vite` (serve) ONLY, never
  // for `vite build`.
  const isDev = command === 'serve'
  const backendPort = Number(env.BACKEND_PORT)
  if (isDev && !backendPort) {
    throw new Error('BACKEND_PORT is not set in .env — refusing to guess the dev proxy target.')
  }
  // 도메인 · 터널 주소로 들어오면 vite 가 Host 헤더를 막는다 — APP_BASE_URL 의 호스트를 허용 (RULES §5.3).
  const appUrl = env.APP_BASE_URL ? new URL(env.APP_BASE_URL) : null
  return {
    plugins: [
      react(),
      // 대시보드의 HTTP 링크로 열어도 OAuth 쿠키를 콜백과 같은 HTTPS 호스트에서 받는다.
      isDev && env.COOKIE_SECURE === 'true' && appUrl?.protocol === 'https:' && {
        name: 'auth-https',
        configureServer(server) {
          server.middlewares.use((req, res, next) => {
            if (req.method !== 'GET' || !req.headers.host?.endsWith(':' + port) ||
                req.headers.host === appUrl.host || !req.url?.startsWith('/') ||
                (req.url !== '/' && !req.headers.accept?.includes('text/html'))) return next()
            res.writeHead(302, { Location: appUrl.origin + req.url, 'Cache-Control': 'no-store' })
            res.end()
          })
        },
      },
    ],
    server: {
      host: '127.0.0.1',
      port,
      strictPort: true, // 포트 점유 시 자동 +1 점프 금지 — 할당 포트 침범 방지 (RULES §4)
      allowedHosts: appUrl ? [appUrl.hostname] : [],
      proxy: isDev
        ? {
            '/.well-known/jwks.json': 'http://127.0.0.1:' + backendPort,
            '^/auth/(?!callback(?:$|[/?])).*': {
              target: `http://127.0.0.1:${backendPort}`,
              changeOrigin: true,
            },
          }
        : undefined,
    },
    preview: {
      host: '127.0.0.1',
      port,
      strictPort: true,
    },
  }
})
