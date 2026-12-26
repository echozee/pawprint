// Package apisvc 는 웹 콘솔을 마주하는 API(HTTP+JSON)이다.
//   GET  /api/hosts        엔드포인트 인벤토리
//   GET  /api/threats      탐지/위협 목록
//   GET  /api/detections   원시 탐지
//   GET  /api/commands     대응 명령 추적
//   POST /api/commands     대응 명령 승인 → 센서 전송 큐 적재
//   GET  /api/feed         실시간 피드 (SSE)
//   GET  /healthz          헬스체크
//   GET  /                 콘솔(prototype/server-ui.html) 정적 서빙
// RBAC/감사는 추후 추가. 프로토타입 콘솔을 그대로 서빙한다.
package apisvc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"pawprint/server/internal/contract"
	"pawprint/server/internal/rules"
	"pawprint/server/internal/store"
)

type Service struct {
	st          store.Store
	consolePath string
	rules       *rules.Set // nil 이면 /api/rules 는 빈 목록
}

func New(st store.Store, consolePath string) *Service {
	return &Service{st: st, consolePath: consolePath}
}

// WithRules 는 /api/rules 가 조회·토글할 룰 집합을 붙인다(수집 엔진과 같은 인스턴스).
func (s *Service) WithRules(set *rules.Set) *Service {
	s.rules = set
	return s
}

func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("/api/hosts", s.cors(s.handleHosts))
	mux.HandleFunc("/api/threats", s.cors(s.handleThreats))
	mux.HandleFunc("/api/detections", s.cors(s.handleDetections))
	mux.HandleFunc("/api/activity", s.cors(s.handleActivity))
	mux.HandleFunc("/api/policy", s.cors(s.handlePolicy))
	mux.HandleFunc("/api/process-tree", s.cors(s.handleProcessTree))
	mux.HandleFunc("/api/rules", s.cors(s.handleRules))
	mux.HandleFunc("/api/commands", s.cors(s.handleCommands))
	mux.HandleFunc("/api/feed", s.cors(s.handleFeed))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })
	mux.HandleFunc("/", s.handleConsole)
}

func (s *Service) cors(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Service) handleHosts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.st.Hosts())
}

func (s *Service) handleThreats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.st.Threats())
}

func (s *Service) handleDetections(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.st.Detections())
}

// handleActivity: 베이스라인 활동 타임라인(위협과 분리).
func (s *Service) handleActivity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.st.Activities())
}

// handlePolicy: GET 은 현재 수집 정책(collection 블록 포함), POST 는 정책 갱신(메모리).
// collection 블록은 센서 번들과 동일 형식(COLLECTION_TIERS §4)이며 서버는 저장·배포만 한다.
func (s *Service) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var p contract.CollectionPolicy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if c := p.Collection; c != nil {
			switch c.Upload.Mode {
			case "", "alert_only", "core", "full":
			default:
				http.Error(w, "collection.upload.mode must be alert_only|core|full", http.StatusBadRequest)
				return
			}
			switch c.Tiers.Fallback {
			case "", "drop", "core", "context":
			default:
				http.Error(w, "collection.tiers.fallback must be drop|core|context", http.StatusBadRequest)
				return
			}
		}
		s.st.SetPolicy(p)
		writeJSON(w, map[string]any{"ok": true, "version": p.Version})
		return
	}
	writeJSON(w, s.st.Policy())
}

// handleProcessTree: 프로세스 계보 조회. ?host_id=..&guid=.. → 조상 사슬 + 자손 서브트리
// (시간 순 정렬, 탐지 플래그·룰 포함). 콘솔 프로세스 다이어그램이 사용한다.
func (s *Service) handleProcessTree(w http.ResponseWriter, r *http.Request) {
	hostID := r.URL.Query().Get("host_id")
	guid := r.URL.Query().Get("guid")
	if hostID == "" || guid == "" {
		http.Error(w, "host_id and guid required", http.StatusBadRequest)
		return
	}
	nodes := s.st.ProcessTree(hostID, guid)
	if nodes == nil {
		nodes = []store.ProcessNode{}
	}
	writeJSON(w, map[string]any{"host_id": hostID, "guid": guid, "nodes": nodes})
}

// handleRules: GET 은 룰 목록(활성 상태 포함), POST {"id":..,"enabled":bool} 는 재빌드 없이 on/off.
// 토글은 메모리 상태라 재시작 시 YAML 의 status 로 복귀한다(영속화는 /api/rules 설계 후속).
func (s *Service) handleRules(w http.ResponseWriter, r *http.Request) {
	if s.rules == nil {
		writeJSON(w, []rules.Info{})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, s.rules.All())
	case http.MethodPost:
		var req struct {
			ID      string `json:"id"`
			Enabled *bool  `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.ID == "" || req.Enabled == nil {
			http.Error(w, "id and enabled required", http.StatusBadRequest)
			return
		}
		info, ok := s.rules.SetEnabled(req.ID, *req.Enabled)
		if !ok {
			http.Error(w, "unknown rule id", http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "rule": info})
	default:
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
	}
}

// handleCommands: GET 는 목록, POST 는 대응 승인(명령 큐 적재).
func (s *Service) handleCommands(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, s.st.Commands())
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
		return
	}
	var c contract.Command
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if c.HostID == "" || c.Type == "" {
		http.Error(w, "host_id and type required", http.StatusBadRequest)
		return
	}
	if c.CommandID == "" {
		c.CommandID = "CMD-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	c.IssuedAt = time.Now().Unix()
	if c.IssuedBy == "" {
		c.IssuedBy = "analyst"
	}
	// ISOLATE/UNISOLATE 는 서버 측 상태도 즉시 반영
	if c.Type == contract.CmdIsolateHost {
		s.st.SetIsolated(c.HostID, true)
	} else if c.Type == contract.CmdUnisolate {
		s.st.SetIsolated(c.HostID, false)
	}
	s.st.EnqueueCommand(c)
	writeJSON(w, map[string]any{"ok": true, "command_id": c.CommandID, "state": contract.StateQueued})
}

// handleFeed: Server-Sent Events 로 탐지 피드를 흘려보낸다(2초 폴링).
func (s *Service) handleFeed(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	seen := map[string]bool{}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	emit := func() {
		for _, d := range s.st.Detections() {
			if seen[d.DetectionID] {
				continue
			}
			seen[d.DetectionID] = true
			b, _ := json.Marshal(d)
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		flusher.Flush()
	}
	emit()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			emit()
		}
	}
}

func (s *Service) handleConsole(w http.ResponseWriter, r *http.Request) {
	if s.consolePath == "" {
		fmt.Fprint(w, "Pawprint API server. Console path not configured (-console).")
		return
	}
	data, err := os.ReadFile(s.consolePath)
	if err != nil {
		http.Error(w, "console not found: "+err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}
