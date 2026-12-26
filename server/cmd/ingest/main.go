// ingest-gw: 센서(Agent)를 마주하는 수집 게이트웨이.
// Windows 에서 개발(go run)하고 GOOS=linux 로 빌드해 Ubuntu 에 배포한다.
//
//	go run ./cmd/ingest -addr :8080
package main

import (
	"flag"
	"log"
	"net/http"

	"pawprint/server/internal/ingestsvc"
	"pawprint/server/internal/rules"
	"pawprint/server/internal/store"
)

func main() {
	addr := flag.String("addr", ":8080", "수집 게이트웨이 리슨 주소")
	certFile := flag.String("cert", "", "mTLS 서버 인증서(PEM). 비우면 평문 HTTP")
	keyFile := flag.String("key", "", "mTLS 서버 키(PEM)")
	rulesDir := flag.String("rules", "./rules", "탐지 룰 YAML 디렉터리 (rules/*.yaml)")
	flag.Parse()

	set, err := rules.LoadDir(*rulesDir)
	if err != nil {
		log.Fatalf("룰 로드 실패: %v", err)
	}
	log.Printf("룰 로드: %d개(활성 %d개) from %s", set.Len(), len(set.Enabled()), *rulesDir)

	st := store.NewMem() // 시드 없는 빈 저장소(데모 호스트는 cmd/pawprint, cmd/api 의 -demo 로만 시드)
	svc := ingestsvc.New(st, set)

	mux := http.NewServeMux()
	svc.Routes(mux)

	srv := &http.Server{Addr: *addr, Handler: logReq(mux)}
	log.Printf("Pawprint ingest-gw listening on %s (tls=%v)", *addr, *certFile != "")
	if *certFile != "" && *keyFile != "" {
		log.Fatal(srv.ListenAndServeTLS(*certFile, *keyFile))
	} else {
		log.Fatal(srv.ListenAndServe())
	}
}

func logReq(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}
