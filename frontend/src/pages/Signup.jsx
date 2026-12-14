import { useState } from 'react'
import { Link } from 'react-router-dom'
import { passwordRejection, signup } from '../api.js'
import { Field, Notice } from '../components.jsx'
import ResendVerification from '../ResendVerification.jsx'

export default function Signup() {
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [notice, setNotice] = useState(null)
  const [busy, setBusy] = useState(false)
  const [registeredEmail, setRegisteredEmail] = useState('')

  async function onSubmit(e) {
    e.preventDefault()
    setBusy(true)
    setNotice(null)
    try {
      const res = await signup(username, email, password)
      if (res.status === 201) {
        setRegisteredEmail(email)
        setPassword('')
      } else if (res.status === 409) {
        setNotice({ status: 'error', text: '가입 실패 — 아이디/이메일이 이미 사용 중일 수 있습니다.' })
      } else if (res.status === 422) {
        const text = await passwordRejection(res)
        setNotice({ status: 'error', text: text ?? '아이디(3 ~ 64자, @ 없이) · 이메일 · 비밀번호(8 ~ 128자)를 확인하세요.' })
      } else {
        setNotice({ status: 'error', text: '가입하지 못했어요. 잠시 후 다시 시도하세요.' })
      }
    } catch {
      setNotice({ status: 'error', text: '서버에 연결할 수 없습니다.' })
    } finally {
      setBusy(false)
    }
  }

  if (registeredEmail) {
    return (
      <section className="card">
        <h1>가입 완료</h1>
        <p className="card-help">
          {registeredEmail}로 보낸 메일의 링크로 인증하세요. 인증 전에도 아이디 · 비밀번호 로그인은 됩니다.
        </p>
        <ResendVerification registeredEmail={registeredEmail} />
        <p className="card-links"><Link to="/">로그인하기</Link></p>
      </section>
    )
  }

  return (
    <section className="card">
      <h1>회원가입</h1>
      <form onSubmit={onSubmit}>
        <Field label="아이디" value={username} onChange={setUsername} autoComplete="username" />
        <Field label="이메일" type="email" value={email} onChange={setEmail} autoComplete="email" />
        <Field
          label="비밀번호"
          type="password"
          value={password}
          onChange={setPassword}
          autoComplete="new-password"
        />
        <button className="btn-primary" type="submit" disabled={busy}>
          {busy ? '가입 중…' : '가입하기'}
        </button>
      </form>
      <Notice status={notice?.status}>{notice?.text}</Notice>

      <p className="card-links">
        <Link to="/">로그인으로 돌아가기</Link>
      </p>
    </section>
  )
}
