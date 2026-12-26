// Package store 는 위협/호스트/탐지/명령의 저장소를 정의한다.
// MVP 는 메모리 구현이며, 추후 ClickHouse(이벤트) + PostgreSQL(메타/위협/감사)로 교체한다.
// 교체 시 이 인터페이스를 유지해 상위 로직을 바꾸지 않는다.
package store

import (
	"sort"
	"sync"
	"time"

	"pawprint/server/internal/contract"
)

// Host 는 엔드포인트 인벤토리 항목.
// tier_*·dropped_by_type·queue_len·dropped 는 센서 heartbeat 의 기동 후 누계 스냅샷
// (COLLECTION_TIERS §5). 과거 센서는 보내지 않으므로 0/빈 값으로 남는다.
type Host struct {
	HostID        string            `json:"host_id"`
	Hostname      string            `json:"hostname"`
	IP            string            `json:"ip"`
	OS            string            `json:"os"`
	User          string            `json:"user"`
	SensorVer     string            `json:"sensor_version"`
	LastSeen      time.Time         `json:"last_seen"`
	Online        bool              `json:"online"`
	RiskScore     int               `json:"risk_score"`
	Isolated      bool              `json:"isolated"`
	DriverOK      bool              `json:"driver_ok"`
	QueueLen      int               `json:"queue_len"`
	Dropped       uint64            `json:"dropped"`
	TierAlert     uint64            `json:"tier_alert"`
	TierCore      uint64            `json:"tier_core"`
	TierContext   uint64            `json:"tier_context"`
	TierDropped   uint64            `json:"tier_dropped"`
	DroppedByType map[string]uint64 `json:"dropped_by_type,omitempty"`
}

// Detection 은 룰 매칭 결과 (LOG_SCHEMA 6장 detection 레코드 축약).
type Detection struct {
	DetectionID     string    `json:"detection_id"`
	RuleID          string    `json:"rule_id"`
	RuleName        string    `json:"rule_name"`
	Severity        string    `json:"severity"` // crit/high/med/low
	Confidence      int       `json:"confidence"`
	HostID          string    `json:"host_id"`
	ProcessGUID     string    `json:"process_guid"`
	AttackTechnique []string  `json:"attack_technique"`
	MatchedEventID  string    `json:"matched_event_id"`
	Tier            string    `json:"tier,omitempty"` // 매칭 이벤트의 수집 등급(alert/core/context). 빈 값 = 과거 센서
	LocalRuleID     string    `json:"local_rule_id,omitempty"` // 센서 로컬 룰 태그(';' 구분 복수). 빈 값 = 로컬 미매칭
	LocalLevel      string    `json:"local_level,omitempty"`   // 로컬 룰 심각도 원문(high/critical ...)
	LocalMode       string    `json:"local_mode,omitempty"`    // tag | kill (kill 은 enforce 전까지 dry-run)
	ThreatID        string    `json:"threat_id"`
	Summary         string    `json:"summary"`
	CreatedAt       time.Time `json:"created_at"`
}

// Activity 는 위협은 아니지만 기록·조사에 중요한 베이스라인 행위(informational).
// 위험 점수에 영향을 주지 않으며, 위협과 분리된 타임라인으로 표시한다.
type Activity struct {
	ActivityID      string    `json:"activity_id"`
	RuleID          string    `json:"rule_id"`
	RuleName        string    `json:"rule_name"`
	Category        string    `json:"category"` // persistence/execution/logon/lateral/c2 ...
	Severity        string    `json:"severity"` // 항상 "info"
	HostID          string    `json:"host_id"`
	AttackTechnique []string  `json:"attack_technique"`
	Summary         string    `json:"summary"`
	CreatedAt       time.Time `json:"created_at"`
}

// ProcessNode 는 프로세스 계보(트리) 노드. process_create 이벤트로 채워지며
// 콘솔의 프로세스 다이어그램(/api/process-tree)이 조회한다. 메모리 보관(호스트당 상한).
type ProcessNode struct {
	GUID        string    `json:"guid"`
	ParentGUID  string    `json:"parent_guid,omitempty"`
	PID         uint32    `json:"pid"`
	ImagePath   string    `json:"image_path,omitempty"`
	CommandLine string    `json:"command_line,omitempty"`
	User        string    `json:"user,omitempty"`
	Signature   string    `json:"signature_status,omitempty"`
	Tier        string    `json:"tier,omitempty"`
	Flagged     bool      `json:"flagged"`           // 탐지(detection)가 이 프로세스를 가리킴
	Rules       []string  `json:"rules,omitempty"`   // 이 프로세스를 가리킨 탐지 룰 ID
	Stub        bool      `json:"stub,omitempty"`    // 생성 이벤트 미수신, 부모 참조로만 복원된 노드
	FirstSeen   time.Time `json:"first_seen"`        // 시간 순 배치 기준
}

// Threat 는 동일 호스트/흐름의 탐지를 묶은 조사 단위.
type Threat struct {
	ThreatID  string    `json:"threat_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"` // new/triage/investigating/containment/closed
	Source    string    `json:"source"` // host/server
	HostID    string    `json:"host_id"`
	Confidence int      `json:"confidence"`
	CreatedAt time.Time `json:"created_at"`
}

// Store 는 저장소 인터페이스.
type Store interface {
	UpsertHost(h Host)
	TouchHost(hostID, sensorVer string, isolated bool)
	ApplyHeartbeat(hb contract.Heartbeat)
	SetIsolated(hostID string, iso bool)
	Hosts() []Host

	AddDetection(d Detection)
	Detections() []Detection
	UpsertThreat(t Threat)
	Threats() []Threat

	AddActivity(a Activity)
	Activities() []Activity

	AddProcess(hostID string, n ProcessNode)
	ProcessTree(hostID, guid string) []ProcessNode

	Policy() contract.CollectionPolicy
	SetPolicy(p contract.CollectionPolicy)

	EnqueueCommand(c contract.Command)
	DequeueCommands(hostID string) []contract.Command
	UpdateCommandState(commandID string, state contract.CommandState)
	// RecordCommand 는 이미 실행이 끝난 명령을 기록만 한다(센서 로컬 자동 대응 LOCAL-… 보고).
	// 디스패치 큐에 넣지 않으므로 센서로 되돌아가지 않는다.
	RecordCommand(c contract.Command)
	Commands() []contract.Command
}

// Mem 은 스레드 안전 메모리 저장소.
type Mem struct {
	mu         sync.Mutex
	hosts      map[string]Host
	detections []Detection
	threats    map[string]Threat
	activities []Activity // 베이스라인 활동(최근 N 건 유지)
	procs      map[string]map[string]*ProcessNode // host_id → guid → 노드
	procOrder  map[string][]string                // host_id → guid 삽입 순서(폐기용)
	policy     contract.CollectionPolicy
	pending    map[string][]contract.Command // host_id -> 미전송 명령
	allCmds    map[string]*contract.Command  // command_id -> 전체 명령(상태 추적)
}

// maxActivities 는 메모리 저장소가 유지하는 활동 최대 개수(초과분은 오래된 것부터 폐기).
const maxActivities = 1000

// maxProcsPerHost 는 호스트당 보관하는 프로세스 노드 상한(초과분은 오래된 것부터 폐기).
const maxProcsPerHost = 5000

// maxTreeNodes 는 ProcessTree 응답의 노드 상한(조상 우선, 자손은 BFS 순).
const maxTreeNodes = 200

// NewMem 는 빈 메모리 저장소를 만든다(데모 호스트 시드 없음).
// 콘솔 라이브 모드에서 실제 센서만 보이도록 기본값은 시드 없음이다.
// 기존 동작(데모 호스트 3대 시드)을 원하면 NewMemWithDemo 를 쓰거나 cmd 에 -demo 플래그를 준다.
func NewMem() *Mem {
	return &Mem{
		hosts:     map[string]Host{},
		threats:   map[string]Threat{},
		procs:     map[string]map[string]*ProcessNode{},
		procOrder: map[string][]string{},
		policy:    contract.DefaultCollectionPolicy(),
		pending:   map[string][]contract.Command{},
		allCmds:   map[string]*contract.Command{},
	}
}

// NewMemWithDemo 는 데모 호스트 3대(FIN-PC-012/FILESRV01/DC01)를 시드한 메모리 저장소를 만든다.
// 콘솔 시연·개발용. 운영/라이브에서는 NewMem 을 사용한다.
func NewMemWithDemo() *Mem {
	m := NewMem()
	seed := []Host{
		{HostID: "FIN-PC-012", Hostname: "FIN-PC-012", IP: "10.10.1.12", OS: "Windows 11 23H2", User: "kim.jy", SensorVer: "1.4.2", Online: true, RiskScore: 0},
		{HostID: "FILESRV01", Hostname: "FILESRV01", IP: "10.10.2.21", OS: "Windows Server 2022", User: "svc_backup", SensorVer: "1.4.2", Online: true},
		{HostID: "DC01", Hostname: "DC01", IP: "10.10.2.10", OS: "Windows Server 2022", User: "SYSTEM", SensorVer: "1.4.2", Online: true},
	}
	for _, h := range seed {
		h.LastSeen = time.Now()
		m.hosts[h.HostID] = h
	}
	return m
}

func (m *Mem) UpsertHost(h Host) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h.LastSeen.IsZero() {
		h.LastSeen = time.Now()
	}
	m.hosts[h.HostID] = h
}

func (m *Mem) TouchHost(hostID, sensorVer string, isolated bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[hostID]
	if !ok {
		h = Host{HostID: hostID, Hostname: hostID}
	}
	h.LastSeen = time.Now()
	h.Online = true
	if sensorVer != "" {
		h.SensorVer = sensorVer
	}
	h.Isolated = isolated
	m.hosts[hostID] = h
}

// ApplyHeartbeat 는 heartbeat 의 상태·수집 등급 통계를 호스트 항목에 반영한다.
// 통계는 센서 기동 후 누계 스냅샷이므로 누적하지 않고 최신 값으로 덮어쓴다.
func (m *Mem) ApplyHeartbeat(hb contract.Heartbeat) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[hb.HostID]
	if !ok {
		h = Host{HostID: hb.HostID, Hostname: hb.HostID}
	}
	h.LastSeen = time.Now()
	h.Online = true
	if hb.SensorVersion != "" {
		h.SensorVer = hb.SensorVersion
	}
	h.Isolated = hb.Isolated
	h.DriverOK = hb.DriverOK
	h.QueueLen = hb.QueueLen
	h.Dropped = hb.Dropped
	h.TierAlert = hb.TierAlert
	h.TierCore = hb.TierCore
	h.TierContext = hb.TierContext
	h.TierDropped = hb.TierDropped
	if len(hb.DroppedByType) > 0 {
		h.DroppedByType = hb.DroppedByType
	}
	m.hosts[hb.HostID] = h
}

func (m *Mem) SetIsolated(hostID string, iso bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.hosts[hostID]; ok {
		h.Isolated = iso
		m.hosts[hostID] = h
	}
}

func (m *Mem) Hosts() []Host {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Host, 0, len(m.hosts))
	for _, h := range m.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RiskScore > out[j].RiskScore })
	return out
}

func (m *Mem) AddDetection(d Detection) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	m.detections = append(m.detections, d)
	// 간단 위험 점수: 심각도 가중 누적 (상한 100)
	if h, ok := m.hosts[d.HostID]; ok {
		h.RiskScore = clamp(h.RiskScore+sevWeight(d.Severity), 0, 100)
		m.hosts[d.HostID] = h
	}
}

func (m *Mem) Detections() []Detection {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Detection, len(m.detections))
	copy(out, m.detections)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Mem) UpsertThreat(t Threat) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	m.threats[t.ThreatID] = t
}

func (m *Mem) Threats() []Threat {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Threat, 0, len(m.threats))
	for _, t := range m.threats {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Mem) AddActivity(a Activity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now()
	}
	if a.Severity == "" {
		a.Severity = contract.SevInfo
	}
	m.activities = append(m.activities, a)
	// 상한 초과 시 오래된 것부터 폐기(메모리 보호).
	if len(m.activities) > maxActivities {
		m.activities = m.activities[len(m.activities)-maxActivities:]
	}
}

func (m *Mem) Activities() []Activity {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Activity, len(m.activities))
	copy(out, m.activities)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// AddProcess 는 프로세스 노드를 등록한다. 이미 있는 노드가 stub 이고 새 정보가 실체면 채워 넣고,
// 실체 노드가 이미 있으면 무시한다(최초 생성 정보 우선). 호스트당 상한 초과 시 오래된 것부터 폐기.
func (m *Mem) AddProcess(hostID string, n ProcessNode) {
	if hostID == "" || n.GUID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if n.FirstSeen.IsZero() {
		n.FirstSeen = time.Now()
	}
	hp, ok := m.procs[hostID]
	if !ok {
		hp = map[string]*ProcessNode{}
		m.procs[hostID] = hp
	}
	if old, exists := hp[n.GUID]; exists {
		// stub → 실체 승격만 허용(생성 이벤트가 늦게 도착한 경우)
		if old.Stub && !n.Stub {
			n.FirstSeen = old.FirstSeen
			cp := n
			hp[n.GUID] = &cp
		}
		return
	}
	cp := n
	hp[n.GUID] = &cp
	m.procOrder[hostID] = append(m.procOrder[hostID], n.GUID)
	for len(m.procOrder[hostID]) > maxProcsPerHost {
		oldest := m.procOrder[hostID][0]
		m.procOrder[hostID] = m.procOrder[hostID][1:]
		delete(hp, oldest)
	}
}

// ProcessTree 는 guid 의 조상 사슬 + 자손 서브트리(BFS)를 시간 정보와 함께 돌려준다.
// 탐지가 가리키는 프로세스는 Flagged/Rules 를 채운다. guid 가 없으면 빈 목록.
func (m *Mem) ProcessTree(hostID, guid string) []ProcessNode {
	m.mu.Lock()
	defer m.mu.Unlock()
	hp := m.procs[hostID]
	if hp == nil || hp[guid] == nil {
		return nil
	}
	// 자식 색인(요청 시 구성 — 호스트당 수천 개 수준이라 충분히 싸다)
	children := map[string][]string{}
	for g, p := range hp {
		if p.ParentGUID != "" {
			children[p.ParentGUID] = append(children[p.ParentGUID], g)
		}
	}
	picked := map[string]bool{}
	var out []ProcessNode
	add := func(g string) bool {
		if picked[g] || len(out) >= maxTreeNodes {
			return false
		}
		if p, ok := hp[g]; ok {
			picked[g] = true
			out = append(out, *p)
			return true
		}
		return false
	}
	// 1) 조상 사슬(루프 가드 포함, 최대 32단)
	for g, depth := guid, 0; g != "" && depth < 32; depth++ {
		if !add(g) {
			break
		}
		g = hp[g].ParentGUID
	}
	// 2) 조상 전체의 자손을 BFS — 형제·사촌까지 흐름이 보이도록 조상들을 큐 시드로 쓴다
	queue := make([]string, 0, len(out))
	for _, p := range out {
		queue = append(queue, p.GUID)
	}
	for len(queue) > 0 && len(out) < maxTreeNodes {
		g := queue[0]
		queue = queue[1:]
		kids := children[g]
		sort.Slice(kids, func(i, j int) bool { return hp[kids[i]].FirstSeen.Before(hp[kids[j]].FirstSeen) })
		for _, c := range kids {
			if add(c) {
				queue = append(queue, c)
			}
		}
	}
	// 3) 탐지 플래그·룰 부착
	flagRules := map[string][]string{}
	for _, d := range m.detections {
		if d.HostID == hostID && d.ProcessGUID != "" && picked[d.ProcessGUID] {
			flagRules[d.ProcessGUID] = appendUniq(flagRules[d.ProcessGUID], d.RuleID)
		}
	}
	for i := range out {
		if rs, ok := flagRules[out[i].GUID]; ok {
			out[i].Flagged = true
			out[i].Rules = rs
		}
	}
	// 시간 순 정렬(콘솔 타임라인 배치 기준)
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out
}

func appendUniq(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func (m *Mem) Policy() contract.CollectionPolicy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.policy
}

func (m *Mem) SetPolicy(p contract.CollectionPolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy = p
}

func (m *Mem) EnqueueCommand(c contract.Command) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c.State = contract.StateQueued
	cp := c
	m.allCmds[c.CommandID] = &cp
	m.pending[c.HostID] = append(m.pending[c.HostID], c)
}

func (m *Mem) DequeueCommands(hostID string) []contract.Command {
	m.mu.Lock()
	defer m.mu.Unlock()
	cmds := m.pending[hostID]
	m.pending[hostID] = nil
	for i := range cmds {
		cmds[i].State = contract.StateSent
		if c, ok := m.allCmds[cmds[i].CommandID]; ok {
			c.State = contract.StateSent
		}
	}
	return cmds
}

func (m *Mem) RecordCommand(c contract.Command) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := c
	m.allCmds[c.CommandID] = &cp
}

func (m *Mem) UpdateCommandState(commandID string, state contract.CommandState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.allCmds[commandID]; ok {
		c.State = state
	}
}

func (m *Mem) Commands() []contract.Command {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]contract.Command, 0, len(m.allCmds))
	for _, c := range m.allCmds {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt > out[j].IssuedAt })
	return out
}

func sevWeight(sev string) int {
	switch sev {
	case "crit":
		return 40
	case "high":
		return 25
	case "med":
		return 12
	default:
		return 5
	}
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
