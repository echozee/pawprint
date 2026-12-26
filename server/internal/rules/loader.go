// Package rules 는 rules/*.yaml(Pawprint/Sigma 부분집합 포맷)을 읽어 실행 가능한 룰 집합으로 만든다.
//
//   - loader.go : YAML 파싱, 스키마 검증, 중복 ID 검사, 활성 상태(enable/disable) 관리
//   - compile.go: detection 의 selection/filter 를 매처 클로저로, condition 을 평가 트리로 컴파일
//
// 룰 파일은 재빌드 없이 바꿀 수 있고, 서버는 기동 시 -rules <dir> 로 읽는다.
// 포맷 정의는 docs/DEFAULT_RULES.md 2장을 따르되 필드명은 contract(JSON) 이름을 그대로 쓴다.
package rules

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"pawprint/server/internal/contract"
)

// Rule 은 컴파일된 룰 하나. match 는 compile.go 가 만든다.
type Rule struct {
	ID            string
	Name          string
	Description   string
	Status        string // stable | test | experimental | deprecated
	Level         string // critical | high | medium | low | info
	Kind          string // threat | baseline
	Category      string // 베이스라인 활동 분류(없으면 첫 전술)
	Confidence    int    // 0~100
	EventType     contract.EventType // "" 이면 모든 유형
	Tactics       []string
	Techniques    []string
	Tags          []string
	Fields        []string
	FalsePositive []string
	References    []string
	SourceFile    string

	enabled bool
	match   func(e *contract.Event) bool
}

// Match 는 이벤트가 룰에 걸리는지 판정한다(유형 선필터 포함).
func (r *Rule) Match(e *contract.Event) bool {
	if e == nil || r.match == nil {
		return false
	}
	if r.EventType != "" && e.Common.EventType != r.EventType {
		return false
	}
	return r.match(e)
}

// SeverityCode 는 store/콘솔이 쓰는 축약 심각도(crit/high/med/low/info)를 돌려준다.
func (r *Rule) SeverityCode() string {
	switch strings.ToLower(r.Level) {
	case "critical", "crit":
		return "crit"
	case "high":
		return "high"
	case "medium", "med":
		return "med"
	case "low":
		return "low"
	default:
		return "info"
	}
}

// Info 는 API 로 노출하는 룰 요약(런타임 활성 상태 포함).
type Info struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Status      string   `json:"status"`
	Level       string   `json:"level"`
	Kind        string   `json:"kind"`
	Category    string   `json:"category,omitempty"`
	Confidence  int      `json:"confidence"`
	EventType   string   `json:"event_type,omitempty"`
	Tactics     []string `json:"tactics"`
	Techniques  []string `json:"techniques"`
	Tags        []string `json:"tags"`
	Enabled     bool     `json:"enabled"`
	Source      string   `json:"source"`
}

// Set 은 스레드 안전한 룰 집합. Evaluate 경로는 Enabled() 스냅샷을 쓴다.
type Set struct {
	mu    sync.RWMutex
	rules []*Rule
	byID  map[string]*Rule
}

// NewSet 은 컴파일된 룰 목록으로 집합을 만든다(중복 ID 는 에러).
func NewSet(rs []*Rule) (*Set, error) {
	s := &Set{byID: map[string]*Rule{}}
	for _, r := range rs {
		if r == nil || r.ID == "" {
			return nil, errors.New("rules: 빈 룰 또는 id 없음")
		}
		if prev, dup := s.byID[r.ID]; dup {
			return nil, fmt.Errorf("rules: 중복 id %s (%s, %s)", r.ID, prev.SourceFile, r.SourceFile)
		}
		s.byID[r.ID] = r
		s.rules = append(s.rules, r)
	}
	sort.SliceStable(s.rules, func(i, j int) bool { return s.rules[i].ID < s.rules[j].ID })
	return s, nil
}

// LoadDir 은 디렉터리의 *.yaml/*.yml 을 모두 읽어 집합을 만든다. 파일 하나라도 깨지면 에러.
func LoadDir(dir string) (*Set, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("rules: 디렉터리 열기 실패 %s: %w", dir, err)
	}
	var files []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(ent.Name()))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, filepath.Join(dir, ent.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("rules: %s 에 yaml 파일이 없음", dir)
	}

	var all []*Rule
	var problems []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		rs, err := Parse(data, filepath.Base(f))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		all = append(all, rs...)
	}
	if len(problems) > 0 {
		return nil, errors.New("rules: 로드 실패\n  " + strings.Join(problems, "\n  "))
	}
	return NewSet(all)
}

// rawRule 은 YAML 한 항목의 원형. detection 은 compile.go 가 해석한다.
type rawRule struct {
	ID            string         `yaml:"id"`
	Name          string         `yaml:"name"`
	Description   string         `yaml:"description"`
	Status        string         `yaml:"status"`
	Level         string         `yaml:"level"`
	Kind          string         `yaml:"kind"`
	Category      string         `yaml:"category"`
	Confidence    any            `yaml:"confidence"`
	Logsource     rawLogsource   `yaml:"logsource"`
	Detection     map[string]any `yaml:"detection"`
	Tags          []string       `yaml:"tags"`
	Fields        []string       `yaml:"fields"`
	FalsePositive []string       `yaml:"falsepositives"`
	References    []string       `yaml:"references"`
}

type rawLogsource struct {
	Product  string `yaml:"product"`
	Category string `yaml:"category"`
}

// categoryToEventType 은 logsource.category → 이벤트 유형 매핑. 비어 있거나 any 면 유형 제한 없음.
var categoryToEventType = map[string]contract.EventType{
	"process_creation":   contract.EvProcessCreate,
	"process_create":     contract.EvProcessCreate,
	"process_terminate":  contract.EvProcessTerminate,
	"process_access":     contract.EvProcessAccess,
	"thread_create":      contract.EvThreadCreate,
	"image_load":         contract.EvImageLoad,
	"file_event":         contract.EvFileEvent,
	"registry_event":     contract.EvRegistryEvent,
	"network_connection": contract.EvNetworkConnect,
	"network_connect":    contract.EvNetworkConnect,
	"dns_query":          contract.EvDnsQuery,
	"named_pipe":         contract.EvNamedPipe,
	"pipe_created":       contract.EvNamedPipe,
	"wmi_activity":       contract.EvWmiActivity,
	"wmi_event":          contract.EvWmiActivity,
	"script_block":       contract.EvScriptBlock,
	"ps_script":          contract.EvScriptBlock,
	"auth_logon":         contract.EvAuthLogon,
	"security_event":     contract.EvAuthLogon,
	"service_install":    contract.EvServiceInstall,
	"scheduled_task":     contract.EvScheduledTask,
}

// Parse 는 YAML 바이트(룰 목록 또는 단일 룰)를 컴파일된 룰로 만든다. source 는 에러 메시지용 파일명.
func Parse(data []byte, source string) ([]*Rule, error) {
	var raws []rawRule
	if err := yaml.Unmarshal(data, &raws); err != nil {
		// 단일 룰 문서(목록이 아닌 매핑)도 허용한다.
		var one rawRule
		if err2 := yaml.Unmarshal(data, &one); err2 != nil || one.ID == "" {
			return nil, fmt.Errorf("%s: yaml 파싱 실패: %v", source, err)
		}
		raws = []rawRule{one}
	}

	var out []*Rule
	var problems []string
	for i := range raws {
		r, err := build(&raws[i], source)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s[%d] %s: %v", source, i, raws[i].ID, err))
			continue
		}
		out = append(out, r)
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "\n  "))
	}
	return out, nil
}

// build 는 원형 룰을 검증·정규화하고 detection 을 컴파일한다.
func build(raw *rawRule, source string) (*Rule, error) {
	if raw.ID == "" {
		return nil, errors.New("id 없음")
	}
	if raw.Name == "" {
		return nil, errors.New("name 없음")
	}
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	if status == "" {
		status = "stable"
	}
	switch status {
	case "stable", "test", "experimental", "deprecated":
	default:
		return nil, fmt.Errorf("status 값 오류: %q", raw.Status)
	}
	level := strings.ToLower(strings.TrimSpace(raw.Level))
	switch level {
	case "critical", "high", "medium", "low", "info":
	case "crit":
		level = "critical"
	case "med":
		level = "medium"
	case "":
		return nil, errors.New("level 없음")
	default:
		return nil, fmt.Errorf("level 값 오류: %q", raw.Level)
	}
	kind := strings.ToLower(strings.TrimSpace(raw.Kind))
	if kind == "" {
		if strings.HasPrefix(raw.ID, "PAW-B-") {
			kind = "baseline"
		} else {
			kind = "threat"
		}
	}
	if kind != "threat" && kind != "baseline" {
		return nil, fmt.Errorf("kind 값 오류: %q", raw.Kind)
	}

	conf, err := parseConfidence(raw.Confidence)
	if err != nil {
		return nil, err
	}

	evType := contract.EventType("")
	if cat := strings.ToLower(strings.TrimSpace(raw.Logsource.Category)); cat != "" && cat != "any" {
		t, ok := categoryToEventType[cat]
		if !ok {
			return nil, fmt.Errorf("logsource.category 알 수 없음: %q", raw.Logsource.Category)
		}
		evType = t
	}

	tactics, techniques := splitTags(raw.Tags)
	category := strings.TrimSpace(raw.Category)
	if category == "" && len(tactics) > 0 {
		category = tactics[0]
	}

	match, err := compileDetection(raw.Detection)
	if err != nil {
		return nil, err
	}

	return &Rule{
		ID:            raw.ID,
		Name:          raw.Name,
		Description:   raw.Description,
		Status:        status,
		Level:         level,
		Kind:          kind,
		Category:      category,
		Confidence:    conf,
		EventType:     evType,
		Tactics:       tactics,
		Techniques:    techniques,
		Tags:          raw.Tags,
		Fields:        raw.Fields,
		FalsePositive: raw.FalsePositive,
		References:    raw.References,
		SourceFile:    source,
		enabled:       status == "stable" || status == "test",
		match:         match,
	}, nil
}

// parseConfidence 는 정수(0~100) 또는 high/medium/low 문자열을 받는다. 비어 있으면 50.
func parseConfidence(v any) (int, error) {
	switch n := v.(type) {
	case nil:
		return 50, nil
	case int:
		return clampConf(n)
	case int64:
		return clampConf(int(n))
	case float64:
		return clampConf(int(n))
	case string:
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "high":
			return 85, nil
		case "medium", "med":
			return 60, nil
		case "low":
			return 40, nil
		case "":
			return 50, nil
		}
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return 0, fmt.Errorf("confidence 값 오류: %q", n)
		}
		return clampConf(i)
	default:
		return 0, fmt.Errorf("confidence 타입 오류: %T", v)
	}
}

func clampConf(n int) (int, error) {
	if n < 0 || n > 100 {
		return 0, fmt.Errorf("confidence 범위 오류: %d", n)
	}
	return n, nil
}

// splitTags 는 attack.<tactic> / attack.tNNNN[.NNN] 태그를 전술·기법 목록으로 나눈다.
func splitTags(tags []string) (tactics, techniques []string) {
	for _, t := range tags {
		t = strings.TrimSpace(t)
		lt := strings.ToLower(t)
		if !strings.HasPrefix(lt, "attack.") {
			continue
		}
		rest := lt[len("attack."):]
		if len(rest) >= 2 && rest[0] == 't' && rest[1] >= '0' && rest[1] <= '9' {
			techniques = append(techniques, "T"+rest[1:])
			continue
		}
		if rest != "" {
			tactics = append(tactics, strings.ReplaceAll(rest, "_", "-"))
		}
	}
	return tactics, techniques
}

// Enabled 는 현재 활성 룰의 스냅샷(ID 순)을 돌려준다.
func (s *Set) Enabled() []*Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Rule, 0, len(s.rules))
	for _, r := range s.rules {
		if r.enabled {
			out = append(out, r)
		}
	}
	return out
}

// Len 은 전체 룰 수.
func (s *Set) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

// All 은 전체 룰 요약(활성 상태 포함)을 돌려준다.
func (s *Set) All() []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Info, 0, len(s.rules))
	for _, r := range s.rules {
		out = append(out, infoOf(r))
	}
	return out
}

// Get 은 ID 로 룰 요약을 찾는다.
func (s *Set) Get(id string) (Info, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byID[id]
	if !ok {
		return Info{}, false
	}
	return infoOf(r), true
}

// SetEnabled 는 룰을 켜거나 끈다(메모리 상태. 재시작 시 YAML 의 status 로 복귀).
func (s *Set) SetEnabled(id string, on bool) (Info, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return Info{}, false
	}
	r.enabled = on
	return infoOf(r), true
}

func infoOf(r *Rule) Info {
	return Info{
		ID: r.ID, Name: r.Name, Description: r.Description, Status: r.Status, Level: r.Level,
		Kind: r.Kind, Category: r.Category, Confidence: r.Confidence, EventType: string(r.EventType),
		Tactics: nonNil(r.Tactics), Techniques: nonNil(r.Techniques), Tags: nonNil(r.Tags),
		Enabled: r.enabled, Source: r.SourceFile,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
