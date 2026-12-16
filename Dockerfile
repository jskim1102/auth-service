# auth backend 이미지 — FastAPI 앱 + Alembic migration, 컨테이너 시작 때 migration 적용 후 uvicorn 실행
FROM python:3.11-slim

WORKDIR /app

# 실행 의존성을 먼저 설치 — 소스만 바뀌면 이 layer는 캐시 재사용 (빌드 빨라짐)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# 앱 소스와 migration만 복사 — tests·keys·.env는 이미지에 안 들어감
# RS256 서명 키는 절대 이미지에 굽지 않음 → 실행 때 읽기 전용 mount (compose: ./keys:/app/keys:ro)
# → 이미지에 비밀 값 없음, JWT_*_KEY_PATH는 그대로 /app/keys를 가리킴
COPY app/ ./app/
COPY alembic/ ./alembic/
COPY alembic.ini ./

# 컨테이너 안 uvicorn 포트 (밖으로는 compose의 BACKEND_PORT로 publish)
EXPOSE 8000

# uvicorn은 이 값이 없으면 127.0.0.1에서 온 X-Forwarded-For를 믿음 → 빈 값 = 아무도 믿지 않음
# 실제 값은 .env의 FORWARDED_ALLOW_IPS로 덮어씀
ENV FORWARDED_ALLOW_IPS=""

# alembic/env.py는 TEST_DATABASE_URL을 우선 사용 → 여기서 빈 값으로 지움
# → 그 값을 담은 host .env(annodock의 docker-compose.auth.yml이 이 모듈의 .env를 재사용)가 있어도
#   컨테이너 안 migration이 테스트 DB로 가지 않음
# 순서: alembic upgrade head(최신 스키마까지 적용) 성공 시에만 uvicorn 시작 (&&)
# exec: sh 대신 uvicorn이 PID 1이 됨 → docker stop의 종료 신호를 uvicorn이 직접 받음
# --host 0.0.0.0: 컨테이너 밖(compose 네트워크·publish 포트)에서 접속 가능하게
CMD ["sh", "-c", "TEST_DATABASE_URL= alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
