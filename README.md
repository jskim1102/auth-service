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
* Compose로 인증 API(Java 25, Spring Boot), React 데모 화면, 전용 PostgreSQL 실행

# 환경변수 (.env)

| 변수 | 값 | 설명 |
|---|---|---|
| `FRONTEND_PORT` | 자동 | 브라우저 접속 포트 |
| `BACKEND_PORT` | 자동 | API·JWKS 직접 접속 포트 |
| `POSTGRES_USER` · `POSTGRES_DB` | 자동 | DB 사용자·DB 이름 |
| `POSTGRES_PASSWORD` | 직접 입력 | 새 DB의 비밀번호 |
| `DATABASE_URL` | 선택 | docker 없이 직접 실행할 때의 DB 접속 주소, `postgresql+asyncpg://` 형식 (docker 는 자동 생성) |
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
| `SMTP_HOST` · `SMTP_PORT` | 자동 | 메일 서버 (기본 Gmail) |
| `SMTP_TLS_MODE` | 자동 | 메일 암호화 방식 — `starttls`(587 포트) · `tls`(465 포트) · `none`(시험용) |
| `SMTP_USER` · `SMTP_PASSWORD` · `SMTP_FROM` | 직접 입력 | 메일 계정 · 앱 비밀번호 · 발신 주소 |
| `COOKIE_SECURE` | 자동 | HTTPS 전용 쿠키 사용 |
| `FORWARDED_ALLOW_IPS` | 선택 | 실제 접속 IP를 전달하는 프록시의 IP·대역 |
| `RATE_LIMIT_LOGIN` | 자동 | IP별 로그인 한도 |
| `RATE_LIMIT_RESET` | 자동 | IP별 재설정 요청·아이디 찾기·인증 메일 재발송 한도, 기능마다 따로 집계 |
| `RATE_LIMIT_MAIL_ADDRESS` | 자동 | 같은 주소로 보내는 메일의 한도, 기능마다 따로 집계 |
| `RATE_LIMIT_MAIL_IP` | 자동 | IP별 메일 발송 요청 한도, 가입 포함 네 기능을 합쳐 집계 |
| `RATE_LIMIT_OAUTH` | 자동 | IP별 SNS 로그인 시작 한도 |
| `JDK_JAVA_OPTIONS` | 선택 | JVM 옵션, 기본값 `-Xmx512m -XX:+UseG1GC`. 입력하면 기본값 전체를 대체 |

* 자동 = `.env.example` 값 그대로
* 외부 배포 시 네 주소 모두 브라우저에서 접속할 실제 HTTPS 주소로 변경
* `ALLOWED_REDIRECT_URIS`에 로그인 완료 화면 `<OAUTH_REDIRECT_BASE>/auth/callback` 등록
* `CORS_ORIGINS`에는 경로 없이 스킴·호스트·포트만 입력하고, 여러 출처는 쉼표로 구분
* 가입 인증 · 비밀번호 재설정 · 아이디 찾기 메일은 SMTP 로 실제 메일함에 발송 — SMTP 미입력 시 메일 미발송
* 메일은 응답과 별도로 발송하므로 실패해도 화면에는 나타나지 않음 — auth 컨테이너 로그의 `email delivery failed`로 확인
* **v1.3.0에서 올릴 때는 배포 전에 `.env`에 `SMTP_TLS_MODE` 추가 필수** — 없으면 서비스가 시작되지 않음. `SMTP_STARTTLS=true`였으면 `starttls` 입력
* 기존 `SMTP_STARTTLS`는 더 이상 쓰지 않지만 배포가 안정될 때까지 남겨 둠 — v1.3.0으로 되돌렸을 때 이 값이 없으면 메일이 암호화 없이 전송됨
* Gmail 은 2단계 인증 뒤 만든 앱 비밀번호(16자리)를 `SMTP_PASSWORD` 에 입력
* HTTPS에서는 `COOKIE_SECURE=true` 유지
* 요청 한도는 `횟수/기간` 형식(예: `20/hour`, `10/30minute`)이며, 변수를 빼면 `.env.example`의 값을 쓰고 빈 값이나 잘못된 형식이면 시작 오류
* 같은 계정의 재설정을 이메일과 아이디로 나눠 요청해 합계가 주소 한도를 넘으면, 429 대신 평소와 같이 응답하고 메일만 보내지 않음 — 이메일과 아이디가 같은 계정인지 드러나지 않게 하기 위함이며, "재설정 메일이 오지 않는다"는 문의의 원인일 수 있음
* 그 밖에 한도를 넘은 요청은 429로 거부 — 횟수는 auth 프로세스의 메모리에 저장되므로 재시작하면 초기화되고, 인스턴스를 늘리면 따로 집계됨
* `RATE_LIMIT_MAIL_IP`와 `RATE_LIMIT_OAUTH`는 `FORWARDED_ALLOW_IPS`를 입력했을 때만 적용 — 입력하지 않으면 모든 사용자가 IP 하나로 보여 서로의 요청을 막게 됨

# 실제 접속 IP와 보안 로그

* 프록시 뒤에서는 모든 사용자가 프록시 IP 하나로 보이므로, `FORWARDED_ALLOW_IPS`에 프록시 주소를 넣어야 IP별 요청 한도와 로그가 사용자별로 구분됨
* 값은 auth 컨테이너에 직접 접속하는 프록시의 주소 — 이 Compose의 nginx라면 아래처럼 주소를 고정한 뒤 `.env`에 `FORWARDED_ALLOW_IPS=172.30.99.10` 입력

```yaml
# docker-compose.override.yml (docker-compose.yml과 같은 폴더에 새로 만듦, 대역은 서버에서 쓰지 않는 값으로)
services:
  frontend:
    networks:
      default:
        ipv4_address: 172.30.99.10
networks:
  default:
    ipam:
      config:
        - subnet: 172.30.99.0/24
```

* 이미 실행 중이었으면 `docker compose down` 뒤 `docker compose up -d`로 네트워크를 다시 만들어야 적용됨 (`-v`를 붙이면 DB까지 삭제되므로 주의)
* 주소를 고정하지 않으면 컨테이너나 네트워크를 다시 만들 때 주소가 바뀔 수 있고, 바뀌면 모든 사용자가 nginx IP 하나로 집계되어 IP 한도를 함께 쓰게 됨
* 네트워크 대역 전체를 입력하지 않음 — Docker는 IPv6 접속과 서버 안의 `localhost` 접속을 게이트웨이 주소(`172.30.99.1`)로 바꿔 전달하므로, 대역을 믿으면 그 접속자가 IP를 속여 한도를 피할 수 있음
* IPv6로 직접 접속한 사용자는 모두 게이트웨이 주소 하나로 집계되어 IP 한도를 함께 씀 — 앞단에 프록시가 없으면 서버 도메인에 IPv6 주소(AAAA)를 등록하지 않음
* 서버에 직접 설치한 프록시가 `localhost`로 연결하면 게이트웨이 주소로 보임 — 이 주소도 함께 입력하되, 먼저 `docker-compose.yml`의 두 포트를 서버 안에서만 접속할 수 있게 바꿈 (예: `"127.0.0.1:${FRONTEND_PORT}:80"`). 방화벽(ufw)만으로는 Docker가 공개한 포트의 IPv4 접속이 막히지 않음
* IP·CIDR 형식이 아닌 값과 `*`, `0.0.0.0/0`은 시작 오류 — 누구나 IP를 속일 수 있음
* 앞단에 프록시가 더 있으면 각 프록시가 `X-Forwarded-For`를 이어서 전달해야 하며, 그 프록시의 주소도 함께 입력
* 적용 후 `docker compose logs auth`에서 `login_failed`의 `ip`가 접속한 PC마다 다른지 확인

보안 이벤트는 auth 컨테이너의 표준 출력에 JSON 한 줄로 기록

```json
{"event": "login_failed", "ts": "2026-12-14T05:12:33.120Z", "ip": "203.0.113.7", "user_id": 7}
```

| `event` | 의미 |
|---|---|
| `login_failed` | 아이디·비밀번호 로그인 실패. 없는 계정이면 `user_id`가 `null` |
| `refresh_reuse` | 살아 있는 세션의 이미 교체된 토큰이 다시 사용됨. 탈취 의심, 해당 로그인은 종료됨 |
| `password_reset` | 비밀번호 재설정 완료 |
| `sns_auto_link` | 같은 이메일의 기존 계정에 SNS 로그인이 연결됨 |

* 여러 탭이 같은 토큰으로 동시에 갱신해도 `refresh_reuse`로 기록될 수 있음
* IP는 개인정보이므로 로그 보관 기간을 정해 운영
* 컨테이너를 새로 만들면 이전 컨테이너의 로그는 삭제됨

# v1.4.0(Python)에서 v2.0.0(Java)으로 전환

* `.env`, 서명 키, DB 데이터를 그대로 사용 — 기존 계정, 로그인 상태, 발송한 메일의 링크가 모두 유지됨
* DB에는 이력 테이블(`flyway_schema_history`) 하나만 추가되며 기존 테이블은 바뀌지 않음
* **v1.3.0 이하에서는 v1.4.0을 먼저 실행해 DB 구조를 갱신해야 함** — v1.4.0 구조가 아니면 DB를 변경하지 않고 이유를 기록한 뒤 시작 중단
* 메모리 약 1GB 필요 — 시작 직후 약 300MB, 로그인이 몰리면 약 800MB까지 사용
* 다른 서비스의 compose로 실행하면 그 폴더에서 `auth`가 있는 파일을 `docker compose -f <파일>`로 지정하고, 이미지 이름은 `docker compose -f <파일> images auth`로 확인

전환 전 확인

* `docker compose exec -e TEST_DATABASE_URL= auth alembic current`의 결과가 `d5a83f6c17e4 (head)`인지 확인
* PostgreSQL 16에서 시험함 — 다른 버전이면 같은 버전의 DB에서 먼저 시험
* 서명 키는 암호 없는 PEM이어야 함 — v1.4.0에서 사용하던 키면 충족
* `DATABASE_URL`의 계정에 테이블 생성 권한 필요 — v1.4.0까지 사용한 계정을 그대로 쓰면 충족

1단계: DB 백업과 현재 이미지 보존, 저장소를 갱신하기 전에 실행

```bash
(umask 077; set -C; docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' > ~/auth-backup.sql) \
  && grep -x -- "-- PostgreSQL database dump complete" ~/auth-backup.sql \
  && docker tag auth-service-auth auth-service:v1.4.0 && echo "1단계 완료"
```

* **`1단계 완료`가 출력되지 않으면 2단계로 진행하지 않음**
* 백업에는 이메일과 비밀번호 해시가 있으므로 저장소 밖에 본인만 읽을 수 있게 저장, 같은 이름의 파일이 있으면 덮어쓰지 않고 중단
* 실패한 백업이 남긴 `~/auth-backup.sql`은 삭제한 뒤 1단계를 다시 실행
* compose에 `postgres` 서비스가 없으면(외부 DB) `docker compose exec`부터 `>` 앞까지를 `docker exec <DB 컨테이너> pg_dump -U <사용자> <DB 이름>`으로 변경

2단계: 저장소 갱신, 빌드, 교체 — 중단 시간은 교체 후 수 초

```bash
git pull && docker compose build auth && docker compose up -d auth \
  && (for i in $(seq 60); do curl -fsS --max-time 5 "http://$(docker compose port auth 8000)/.well-known/jwks.json" && exit; sleep 1; done; exit 1) \
  && docker compose exec -e JDK_JAVA_OPTIONS= auth java -version \
  && docker compose exec frontend nginx -s reload && echo "2단계 완료"
```

* 다른 서비스의 compose로 실행하면 `git pull`은 그 서비스가 아니라 이 저장소에서 실행: `git -C <auth-service 폴더> pull`
* `auth`와 `frontend`가 서로 다른 compose 파일에 있으면 nginx 명령은 `frontend`가 있는 파일로 실행
* `java -version`은 이전 Python 이미지가 그대로 실행되지 않았는지 확인하는 용도, 실패하면 저장소가 v2.0.0으로 갱신되었는지 확인
* auth 컨테이너의 IP가 바뀔 수 있으므로 앞단 nginx의 설정을 다시 읽음
* 공개키는 다른 서비스가 몇 분 동안 보관하므로 화면이 아니라 위와 같이 auth에서 직접 확인
* 이어서 로그인, 토큰 갱신, 메일 수신을 실제 화면에서 확인
* `2단계 완료`가 출력되지 않으면 `docker compose logs auth`에서 이유를 확인하고 아래 절차로 복귀

v1.4.0으로 복귀, DB 변경이나 복원 불필요

```bash
docker tag auth-service:v1.4.0 auth-service-auth
docker compose up -d --no-build auth
docker compose exec frontend nginx -s reload
```

* 전환 후 가입한 계정과 변경한 비밀번호도 v1.4.0에서 그대로 사용 가능

# 개발

* 테스트: `./gradlew test` — JDK 25와 실행 중인 Docker 필요 (PostgreSQL 컨테이너를 자동으로 실행)
* docker 없이 실행: `.env`에 `DATABASE_URL`을 입력하고 `frontend`에서 `npm ci`를 실행한 뒤 `./dev.sh up`, 종료는 `./dev.sh down` — JDK 25, Node.js, Python 3 필요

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
* 아이디·비밀번호로 새로 가입한 계정은 이메일을 인증해야 로그인 가능 — 인증 전에는 비밀번호가 맞아도 403(`email_not_verified`). 이 기능이 들어오기 전에 가입한 계정과 SNS로 가입한 계정은 제외
* 이메일 인증은 `POST /auth/login`에 인증 메일의 토큰(`verification_token`)을 함께 보내거나, 비밀번호 재설정에 성공하면 완료. 로그인한 미인증 계정은 `POST /auth/email/verify`(Bearer 토큰 필요)도 사용 가능
* 이미 인증된 계정은 `verification_token`이 무효여도 로그인되므로, 200 응답만으로 링크의 계정이 인증됐다고 판단하면 안 됨 — 토큰 없이 먼저 로그인하고, 403이면 토큰을 함께 보내 다시 로그인하고 200이면 `POST /auth/email/verify`를 호출하는 방식 권장
* 인증 메일이 발송되지 않으면 새로 가입한 사용자가 로그인하지 못하므로 배포 후 실제 메일로 가입과 인증 확인 필수
* 가입·재설정 때 유출된 적이 있거나 아이디·이메일 앞부분이 들어간 비밀번호는 422로 거부 — 기존 비밀번호로 로그인하는 데에는 영향 없음
* 유출 여부는 `api.pwnedpasswords.com`에 비밀번호 해시의 앞 5자리만 보내 조회하며, 2초 안에 조회하지 못하면 통과시키고 `Breached password lookup failed`를 기록 — 외부 접속이 막힌 서버에서는 검사되지 않음
* refresh token은 `/auth` 경로의 httpOnly 쿠키로만 전달 — 로그인·토큰 갱신·SNS 로그인의 응답 본문에는 `access_token`만 있음. 본문에서 `refresh_token`을 읽는 호스트 화면은 이 버전보다 먼저 고쳐 배포해야 함
* access token의 `email_verified`는 발급 시점의 이메일 인증 여부 — 이메일이 없으면 `false`이고, 로그인한 상태에서 인증을 마쳤으면 토큰을 갱신하거나 다시 로그인해야 `true`로 바뀜
* 외부 구글 로그인은 도메인의 HTTPS 콜백 주소가 필수이며 IP 주소·HTTP 콜백은 등록 불가
* 네이버가 제공하는 이메일은 사용자가 수정할 수 있는 연락처이므로 계정 합치기에서 제외하고 네이버 계정 번호로만 로그인
* 깃허브는 깃허브가 인증한 기본 이메일만 계정 합치기에 사용하며, `GITHUB_SCOPE`에서 `user:email`을 빼면 깃허브 계정 번호로만 로그인
* 마지막 토큰 갱신 후 14일 또는 로그인 후 30일이 지나면 다시 로그인 필요
* 인증 컨테이너가 시작될 때마다 DB 구조를 확인하고, 빈 DB에는 테이블 자동 생성
* 만료된 토큰과 가입 후 7일 동안 인증하지 않은 계정은 시작할 때와 하루에 한 번 DB에서 자동 삭제 — 계정 삭제는 인증해야 로그인할 수 있는 새 계정만 대상이며, 지워진 이메일과 아이디로 다시 가입 가능
* `docker compose down -v` 실행 시 `postgres_data` 볼륨에 저장된 계정 DB까지 삭제
* 비밀번호 계산은 4건씩 동시에 처리하고 나머지는 대기 — 로그인 20건이 동시에 들어오면 응답 시간 중앙값 약 0.5초, 95백분위 약 0.8초 (Apple Silicon의 컨테이너에서 측정)
* 종료할 때 접수한 요청과 메일을 각각 최대 3초 기다림 — 종료 대기 시간을 10초보다 짧게 줄이면 메일이 발송되지 않을 수 있음
* 재시작·업그레이드 시 기존 JWT 키를 유지하고 `.env`와 개인 키는 비공개로 보관
