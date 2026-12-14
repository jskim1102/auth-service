# auth-service

![auth-service 로그인 화면](docs/screenshot.png)

# 설치 · 실행

```bash
git clone https://github.com/jskim1102/auth-service
cd auth-service
cp .env.example .env
```

* `.env`의 `POSTGRES_PASSWORD`에 영문·숫자 비밀번호 입력 (DB 접속 주소는 compose 가 이 값으로 생성)
* 아래 환경변수 표에 따라 접속 주소 네 곳과 사용할 SNS·메일 설정 입력
* 로컬 HTTP 시험에서만 `COOKIE_SECURE=false`로 변경
* 최초 설치 시 JWT 서명 키 한 쌍 생성 후 실행

```bash
mkdir -p keys && openssl genrsa -out keys/jwt_private.pem 2048
openssl rsa -in keys/jwt_private.pem -pubout -out keys/jwt_public.pem
docker compose up -d
```

접속 : `http://localhost:<FRONTEND_PORT>`

# 요약

* 다른 웹 서비스에서 HTTP로 호출할 수 있는 독립 인증 서비스
* 아이디·이메일 로그인, 이메일 인증, 아이디 찾기, 비밀번호 재설정 지원
* 네이버·카카오·구글·깃허브 로그인과 RS256 토큰의 공개 키(JWKS) 검증 지원
* Compose로 인증 API, React 데모 화면, 전용 PostgreSQL 실행

# 환경변수 (.env)

| 변수 | 값 | 설명 |
|---|---|---|
| `FRONTEND_PORT` | 자동 | 브라우저 접속 포트 |
| `BACKEND_PORT` | 자동 | API·JWKS 직접 접속 포트 |
| `POSTGRES_USER` · `POSTGRES_DB` | 자동 | DB 사용자·DB 이름 |
| `POSTGRES_PASSWORD` | 직접 입력 | 새 DB의 비밀번호 |
| `DATABASE_URL` | 선택 | docker 없이 직접 실행할 때의 DB 접속 주소 (docker 는 자동 생성) |
| `JWT_ALGORITHM` | 자동 | 서명 방식 RS256 |
| `JWT_PRIVATE_KEY_PATH` · `JWT_PUBLIC_KEY_PATH` | 자동 | 서명 키·공개 키 파일 경로 |
| `ACCESS_TTL` | 자동 | 접근 토큰 유효 시간(초), 최대 900 |
| `NAVER_CLIENT_ID` · `NAVER_CLIENT_SECRET` | 선택 | 네이버 로그인 앱 자격 증명 |
| `KAKAO_CLIENT_ID` · `KAKAO_CLIENT_SECRET` | 선택 | 카카오 로그인 앱 자격 증명 |
| `GOOGLE_CLIENT_ID` · `GOOGLE_CLIENT_SECRET` | 선택 | 구글 로그인 앱 자격 증명 |
| `GITHUB_CLIENT_ID` · `GITHUB_CLIENT_SECRET` | 선택 | 깃허브 로그인 앱 자격 증명 |
| `NAVER_SCOPE` · `KAKAO_SCOPE` · `GOOGLE_SCOPE` · `GITHUB_SCOPE` | 선택 | 제공자별 요청 권한 |
| `ALLOWED_REDIRECT_URIS` | 직접 입력 | 로그인 완료 화면 주소 목록 |
| `CORS_ORIGINS` | 직접 입력 | API 호출을 허용할 브라우저 출처 |
| `OAUTH_REDIRECT_BASE` | 직접 입력 | SNS 콜백의 기준 주소 |
| `APP_BASE_URL` | 직접 입력 | 인증·비밀번호 재설정 메일의 기준 주소 |
| `SMTP_HOST` · `SMTP_PORT` · `SMTP_STARTTLS` | 자동 | 메일 서버 (기본 Gmail) |
| `SMTP_USER` · `SMTP_PASSWORD` · `SMTP_FROM` | 직접 입력 | 메일 계정 · 앱 비밀번호 · 발신 주소 |
| `COOKIE_SECURE` | 자동 | HTTPS 전용 쿠키 사용 |
| `TEST_DATABASE_URL` | 선택 | 개발 PC의 pytest 전용 DB 주소 |

* 자동 = `.env.example` 값 그대로
* 외부 배포 시 네 주소 모두 브라우저에서 접속할 실제 HTTPS 주소로 변경
* `ALLOWED_REDIRECT_URIS`에 로그인 완료 화면 `<OAUTH_REDIRECT_BASE>/auth/callback` 등록
* `CORS_ORIGINS`에는 경로 없이 스킴·호스트·포트만 입력하고, 여러 출처는 쉼표로 구분
* 가입 인증 · 비밀번호 재설정 · 아이디 찾기 메일은 SMTP 로 실제 메일함에 발송 — SMTP 미입력 시 메일 미발송
* Gmail 은 2단계 인증 뒤 만든 앱 비밀번호(16자리)를 `SMTP_PASSWORD` 에 입력
* HTTPS에서는 `COOKIE_SECURE=true` 유지

# 포트 · 방화벽

| 서비스 | 포트 변수 | 기본 TCP 포트 | 외부 개방 |
|---|---|---|---|
| 브라우저 화면 | `FRONTEND_PORT` | 5176 | 필요 |
| 인증 API·JWKS | `BACKEND_PORT` | 8003 | 필요할 때만 |
| PostgreSQL | — | 5432 (컨테이너 내부) | — |

* 브라우저는 프런트엔드 포트 하나로 접속하며 nginx가 `/auth/` 아래 API 요청을 인증 서비스로 전달
* 다른 서비스가 API·JWKS를 직접 호출할 때만 백엔드 포트 개방
* PostgreSQL 포트는 호스트에 미게시
* 외부 HTTPS 접속은 TLS를 처리하는 리버스 프록시에서 프런트엔드 포트로 연결
* Linux에서 프런트엔드 기본 포트로 직접 접속할 때의 ufw 예시

```bash
sudo ufw allow 5176/tcp
```

# SNS 콘솔에 등록할 콜백 주소

* `<OAUTH_REDIRECT_BASE>`를 실제 접속 주소로 바꾼 뒤 각 제공자 콘솔에 아래 주소 등록

| 콘솔 | 등록할 콜백 주소 |
|---|---|
| 네이버 | `<OAUTH_REDIRECT_BASE>/auth/oauth/naver/callback` |
| 카카오 | `<OAUTH_REDIRECT_BASE>/auth/oauth/kakao/callback` |
| 구글 | `<OAUTH_REDIRECT_BASE>/auth/oauth/google/callback` |
| 깃허브 | `<OAUTH_REDIRECT_BASE>/auth/oauth/github/callback` |

# 주의

* **인증 없는 데모 화면 아님** — 실제 계정과 토큰을 만들고 메일을 보내는 인증 흐름 시연용 최소 화면으로, 서비스용 화면은 별도 구성
* 이메일 인증은 가입한 본인의 Bearer 토큰을 함께 보내는 `POST /auth/email/verify` 또는 비밀번호 재설정 성공으로 완료
* 로그인 상태가 풀렸으면 해당 계정으로 로그인한 뒤 메일의 인증 링크를 다시 열어 확인
* 외부 구글 로그인은 도메인의 HTTPS 콜백 주소가 필수이며 IP 주소·HTTP 콜백은 등록 불가
* 네이버가 제공하는 이메일은 사용자가 수정할 수 있는 연락처이므로 계정 합치기에서 제외하고 네이버 계정 번호로만 로그인
* 깃허브는 깃허브가 인증한 기본 이메일만 계정 합치기에 사용하며, `GITHUB_SCOPE`에서 `user:email`을 빼면 깃허브 계정 번호로만 로그인
* 마지막 토큰 갱신 후 14일 또는 로그인 후 30일이 지나면 다시 로그인 필요
* 인증 컨테이너가 시작될 때마다 DB 마이그레이션 자동 적용
* 기존 데이터가 바뀌는 마이그레이션이 있으므로 새 버전으로 다시 빌드·실행하기 전에 DB 백업 필수
* `docker compose down -v` 실행 시 `postgres_data` 볼륨에 저장된 계정 DB까지 삭제
* 재시작·업그레이드 시 기존 JWT 키를 유지하고 `.env`와 개인 키는 비공개로 보관
