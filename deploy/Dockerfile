# Pawprint 서버 멀티스테이지 빌드 (Ubuntu/Linux 타깃).
# Windows 에서 개발 후 이 이미지로 빌드하면 동일 바이너리가 Ubuntu 에서 실행된다.
FROM golang:1.22 AS build
WORKDIR /src
COPY server/ ./server/
WORKDIR /src/server
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/pawprint ./cmd/pawprint

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/pawprint /pawprint
EXPOSE 8080
ENTRYPOINT ["/pawprint"]
