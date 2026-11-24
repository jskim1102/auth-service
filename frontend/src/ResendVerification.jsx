import { useState } from 'react'
import { resendVerification } from './api.js'
import { Field, Notice } from './components.jsx'

export default function ResendVerification({ registeredEmail }) {
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState(null)

  async function onSubmit(e) {
    e.preventDefault()
    setBusy(true)
    setNotice(null)
    try {
      const res = await resendVerification(registeredEmail ?? email)
      if (res.status === 202) {
        setNotice({ status: 'ok', text: '받을 수 있는 주소면 메일을 보냈어요.' })
      } else {
        setNotice({ status: 'error', text: '메일을 요청하지 못했어요. 잠시 후 다시 시도하세요.' })
      }
    } catch {
      setNotice({ status: 'error', text: '서버에 연결할 수 없습니다.' })
    } finally {
      setBusy(false)
    }
  }

  const label = registeredEmail ? '인증 메일 다시 보내기' : '인증 메일 다시 받기'
  return (
    <form onSubmit={onSubmit}>
      {!registeredEmail && (
        <Field label="가입 이메일" type="email" value={email} onChange={setEmail} autoComplete="email" />
      )}
      <button className="btn-primary" type="submit" disabled={busy}>
        {busy ? '전송 중…' : label}
      </button>
      <div aria-live="polite"><Notice status={notice?.status}>{notice?.text}</Notice></div>
    </form>
  )
}
