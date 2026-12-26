# Pawprint 서버 배포 (Ubuntu)

## 사전 준비 (Ubuntu 22.04+)
```bash
sudo apt update && sudo apt install -y docker.io docker-compose-plugin
```

## 기동
```bash
cd deploy
cp .env.example .env     # 비밀값 수정
docker compose up -d --build
```
- 콘솔: `https://<서버>/`  (nginx TLS 종단 → pawprint 올인원)
- 수집 게이트웨이(MVP): `http://<서버>:8080/v1/*`

## 구성요소
| 서비스 | 역할 | 포트 |
|---|---|---|
| pawprint | 올인원 서버(ingest+api) MVP | 8080 |
| clickhouse | 이벤트 저장 | 8123/9000 |
| postgres | 위협/메타/감사 | 5432 |
| nats | 이벤트 파이프라인(JetStream) | 4222 |
| minio | 수집 파일 보관 | 9000/9001 |
| nginx | TLS 종단/프록시 | 80/443 |

## 운영 전환
MVP 메모리 저장소는 단일 프로세스(pawprint)용이다. 수평 확장 시 `cmd/ingest`·`cmd/api`·`cmd/detector`·`cmd/correlator`·`cmd/dispatcher` 를 분리하고 상태를 ClickHouse/PostgreSQL 로 옮긴다. 자세한 설계는 `../docs/IMPLEMENTATION.md`.
