import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { verifyEmail } from '../api.js'
import { Notice } from '../components.jsx'
import ResendVerification from '../ResendVerification.jsx'

function VerifyToken({ token }) {
  const [state, setState] = useState('ready')

  async function onVerify() {
    setState('pending')
    try {
      const res = await verifyEmail(token)
      if (res.status === 204) setState('verified')
      else if (res.status === 400) setState('invalid')
      else setState('failed')
    } catch {
      setState('offline')
    }
  }

  if (state === 'verified') return <Notice status="ok">이메일 인증이 완료됐어요.</Notice>
  if (state === 'invalid') {
    return (
      <>
        <Notice status="error">링크가 만료됐거나 이미 쓴 링크예요.</Notice>
        <ResendVerification />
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
