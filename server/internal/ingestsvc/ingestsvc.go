// Package ingestsvc 는 센서(Agent)를 마주하는 수집 게이트웨이(HTTP+JSON, M1 부트스트랩)이다.
// 엔드포인트:
//   POST /v1/enroll          센서 등록 → host_id/토큰 발급
//   POST /v1/events          이벤트 배치 업로드 → 룰 평가
//   POST /v1/heartbeat       상태 보고
//   GET  /v1/commands        승인된 대응 명령 수신 (호스트별, 폴링)
//   POST /v1/results         명령 실행 결과 회신
// gRPC 전환 시 proto/agent.proto 의 AgentGateway.Connect 양방향 스트림으로 대체한다.
package ingestsvc

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"pawprint/server/internal/contract"
	"pawprint/server/internal/detect"
	"pawprint/server/internal/rules"
	"pawprint/server/internal/store"
)

type Service struct {
	st     store.Store
	engine *detect.Engine
}

// New 는 저장소와 룰 집합(rules.LoadDir 결과)으로 수집 서비스를 만든다.
func New(st store.Store, set *rules.Set) *Service {
	return &Service{st: st, engine: detect.New(st, set)}
}

// Engine 은 탐지 엔진(룰 집합 API 노출용).
func (s *Service) Engine() *detect.Engine { return s.engine }

// Routes 는 핸들러를 mux 에 등록한다.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/enroll", s.handleEnroll)
	mux.HandleFunc("/v1/events", s.handleEvents)
	mux.HandleFunc("/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/v1/commands", s.handleCommands)
	mux.HandleFunc("/v1/results", s.handleResults)
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return false
	}
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Service) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req contract.EnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	// MVP: 토큰 검증 생략. host_id = hostname.
	hostID := req.Hostname
	if hostID == "" {
		hostID = "host-" + time.Now().Format("150405")
	}
	s.st.UpsertHost(store.Host{
		HostID: hostID, Hostname: req.Hostname, IP: req.IP, OS: req.OS,
		SensorVer: req.SensorVersion, Online: true, LastSeen: time.Now(),
	})
	log.Printf("[enroll] host=%s os=%s ip=%s", hostID, req.OS, req.IP)
	writeJSON(w, contract.EnrollReply{HostID: hostID, AgentToken: "dev-token-" + hostID, ServerKeyID: "pawprint-mvp"})
}

func (s *Service) handleEvents(w http.ResponseWriter, r *http.Request) {
	var batch contract.EventBatch
	if !readJSON(w, r, &batch) {
		return
	}
	dets := 0
	for _, e := range batch.Events {
		if e.Common.HostID != "" {
			s.st.TouchHost(e.Common.HostID, e.Common.SensorVersion, false)
		}
		// 프로세스 계보 축적(콘솔 프로세스 다이어그램용). 부모는 생성 이벤트를 못 받았을 수
		// 있으므로(센서 기동 전 프로세스) 참조 필드로 stub 노드를 만들어 사슬을 잇는다.
		if e.Common.EventType == contract.EvProcessCreate && e.Common.ProcessGUID != "" {
			ts := time.Unix(0, e.Common.TimestampUTC)
			if e.Common.ParentProcessGUID != "" {
				s.st.AddProcess(e.Common.HostID, store.ProcessNode{
					GUID: e.Common.ParentProcessGUID, PID: e.Common.PPID,
					ImagePath: e.Common.ParentImagePath, Stub: true, FirstSeen: ts.Add(-time.Millisecond),
				})
			}
			s.st.AddProcess(e.Common.HostID, store.ProcessNode{
				GUID: e.Common.ProcessGUID, ParentGUID: e.Common.ParentProcessGUID,
				PID: e.Common.PID, ImagePath: e.Common.ImagePath, CommandLine: e.Common.CommandLine,
				User: e.Common.User, Signature: e.Common.SignatureStatus, Tier: e.Common.Tier,
				FirstSeen: ts,
			})
		}
		for _, d := range s.engine.Evaluate(e) {
			dets++
			log.Printf("[DETECTION] %s (%s) host=%s rule=%s tier=%s tech=%v", d.RuleName, d.Severity, d.HostID, d.RuleID, d.Tier, d.AttackTechnique)
		}
	}
	log.Printf("[events] received=%d dropped=%d detections=%d", len(batch.Events), batch.Dropped, dets)
	writeJSON(w, map[string]any{"ok": true, "received": len(batch.Events), "detections": dets})
}

func (s *Service) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var hb contract.Heartbeat
	if !readJSON(w, r, &hb) {
		return
	}
	s.st.ApplyHeartbeat(hb)
	writeJSON(w, map[string]any{"ok": true})
}

// handleCommands 는 호스트의 미전송 대응 명령을 반환한다(폴링).
func (s *Service) handleCommands(w http.ResponseWriter, r *http.Request) {
	hostID := r.URL.Query().Get("host_id")
	if hostID == "" {
		http.Error(w, "host_id required", http.StatusBadRequest)
		return
	}
	cmds := s.st.DequeueCommands(hostID)
	if len(cmds) > 0 {
		log.Printf("[dispatch] host=%s commands=%d", hostID, len(cmds))
	}
	writeJSON(w, map[string]any{"commands": cmds})
}

func (s *Service) handleResults(w http.ResponseWriter, r *http.Request) {
	var res contract.CommandResult
	if !readJSON(w, r, &res) {
		return
	}
	// 로컬 자동 대응 보고(LOCAL-<event_id>-<rule_id>): 서버가 발행한 적 없는 명령이므로
	// 완료 상태의 레코드를 새로 만든다(AUTO_RESPONSE_DESIGN §5). 위협은 같은 이벤트의
	// 탐지 경로(local_rule_id 태그)가 이미 upsert 하므로 여기서 다시 만들지 않는다.
	if strings.HasPrefix(res.CommandID, "LOCAL-") {
		s.st.RecordCommand(contract.Command{
			CommandID: res.CommandID,
			Type:      contract.CmdKillProcess,
			IssuedBy:  "sensor-local",
			IssuedAt:  time.Now().Unix(), // 초 단위 — 분석가 명령(apisvc)과 같은 필드로 정렬·표시한다
			ThreatID:  "THR-" + res.HostID + "-" + res.ProcessGUID,
			HostID:    res.HostID,
			State:     res.State,
		})
		log.Printf("[LOCAL-RESPONSE] host=%s rule=%s state=%s msg=%s command=%s",
			res.HostID, res.RuleID, res.State, res.Message, res.CommandID)
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	s.st.UpdateCommandState(res.CommandID, res.State)
	log.Printf("[result] command=%s state=%s msg=%s", res.CommandID, res.State, res.Message)
	writeJSON(w, map[string]any{"ok": true})
}
