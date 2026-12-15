import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { login, refreshAccess, verifyEmail } from '../api.js'
import { getToken, setToken } from '../auth-store.js'
import { Field, Notice } from '../components.jsx'
import ResendVerification from '../ResendVerification.jsx'

function VerifyToken({ token }) {
  const [state, setState] = useState('ready')
  const [identifier, setIdentifier] = useState('')
  const [password, setPassword] = useState('')
  const [loginError, setLoginError] = useState(null)
  const navigate = useNavigate()

  // 인증이 끝나면 이미 로그인된 상태라 바로 내 정보 화면으로 간다.
  useEffect(() => {
    if (state !== 'verified') return undefined
    const t = setTimeout(() => navigate('/me'), 1200)
    return () => clearTimeout(t)
  }, [state, navigate])

  async function verifyWith(access) {
    const res = await verifyEmail(token, access)
    if (res.status === 204) setState('verified')
    else if (res.status === 401) setState('login')
    else if (res.status === 400) setState('invalid')
    else setState('failed')
  }

  async function onVerify() {
    setState('pending')
    let access
    try {
      access = getToken()
      if (!access) {
        const refresh = await refreshAccess()
        if (refresh.ok) access = (await refresh.json()).access_token
        if (!access) {
          setState('login')
          return
        }
        setToken(access)
      }
      await verifyWith(access)
    } catch {
      setState(access ? 'offline' : 'login')
    }
  }

  // 로그인이 안 돼 있으면 이 화면에서 바로 로그인하고, 이어서 인증까지 끝낸다 (본인 확인 = 비밀번호).
  // 토큰은 403일 때만 보낸다: 이미 인증된 다른 계정은 토큰이 무효여도 로그인돼 인증된 것으로 잘못 보인다.
  async function onLogin(e) {
    e.preventDefault()
    setLoginError(null)
    setState('logging-in')
    try {
      let res = await login(identifier, password)
      const verifying = res.status === 403
      if (verifying) res = await login(identifier, password, token)
      if (verifying && res.status === 400) {
        setState('invalid')
        return
      }
      if (!res.ok) {
        setLoginError('로그인 실패 — 아이디 또는 비밀번호를 확인하세요.')
        setState('login')
        return
      }
      const data = await res.json()
      if (data.access_token) setToken(data.access_token)
      if (verifying) setState('verified')
      else await verifyWith(data.access_token)
    } catch {
      setLoginError('서버에 연결할 수 없습니다.')
      setState('login')
    }
  }

  if (state === 'verified') return <Notice status="ok">이메일 인증이 완료됐어요. 잠시 뒤 내 정보 화면으로 이동해요.</Notice>
  if (state === 'login' || state === 'logging-in') {
    return (
      <>
        <Notice status="info">가입한 계정으로 로그인하면 바로 인증이 끝나요.</Notice>
        <form onSubmit={onLogin}>
          <Field label="아이디" value={identifier} onChange={setIdentifier} autoComplete="username" />
          <Field label="비밀번호" type="password" value={password} onChange={setPassword} autoComplete="current-password" />
          <button className="btn-primary" type="submit" disabled={state === 'logging-in'}>
            {state === 'logging-in' ? '인증 중…' : '로그인하고 인증하기'}
          </button>
        </form>
        {loginError && <Notice status="error">{loginError}</Notice>}
      </>
    )
  }
  if (state === 'invalid') {
    return (
      <>
        <Notice status="error">링크가 만료됐거나 이미 사용됐거나 다른 계정으로 로그인했어요.</Notice>
        <ResendVerification />
        <button className="btn-primary" type="button" onClick={() => setState('login')}>가입한 계정으로 로그인하기</button>
      </>
    )
  }

  return (
    <>
      <button className="btn-primary" type="button" onClick={onVerify} disabled={state === 'pending'}>
        {state === 'pending' ? '인증 중…' : '이메일 인증하기'}
      </button>
      {state === 'offline' && <Notice status="error">서버에 연결할 수 없습니다.</Notice>}
      {state === 'failed' && <Notice status="error">인증하지 못했어요. 잠시 후 다시 시도하세요.</Notice>}
    </>
  )
}

export default function VerifyEmail() {
  const [params] = useSearchParams()
  const token = params.get('token')
  return (
    <section className="card">
      <h1>이메일 인증</h1>
      <div aria-live="polite">
        {token ? <VerifyToken key={token} token={token} /> : <ResendVerification />}
      </div>
      <p className="card-links"><Link to="/">로그인으로 돌아가기</Link></p>
    </section>
  )
}
