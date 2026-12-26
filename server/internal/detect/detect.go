// Package detect 는 단일 이벤트 탐지 룰을 평가한다.
// 룰은 rules/*.yaml(Pawprint/Sigma 부분집합)에서 internal/rules 로더가 읽어 컴파일하며,
// 이 패키지는 매칭 결과를 탐지(Detection)/위협(Threat)/활동(Activity)으로 저장소에 기록한다.
package detect

import (
	"fmt"
	"strings"

	"pawprint/server/internal/contract"
	"pawprint/server/internal/rules"
	"pawprint/server/internal/store"
)

// fieldStr 은 이벤트 fields 에서 문자열 값을 읽는다(없으면 "").
func fieldStr(e contract.Event, key string) string {
	if v, ok := e.Fields[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// activityDetail 은 활동 요약에 쓸 대표 식별 문자열을 고른다(이벤트 타입별).
func activityDetail(e contract.Event) string {
	if p := fieldStr(e, "file_path"); p != "" {
		return p
	}
	if d := fieldStr(e, "domain"); d != "" {
		return d
	}
	if s := fieldStr(e, "service_name"); s != "" {
		return s
	}
	if t := fieldStr(e, "task_name"); t != "" {
		return t
	}
	if e.Common.ImagePath != "" {
		return e.Common.ImagePath
	}
	return e.Common.Hostname
}

// Engine 은 룰을 이벤트에 적용하고 탐지를 저장소에 기록한다.
type Engine struct {
	st    store.Store
	rules *rules.Set
}

// New 는 저장소와 룰 집합으로 엔진을 만든다. set 이 nil 이면 아무 룰도 평가하지 않는다.
func New(st store.Store, set *rules.Set) *Engine {
	return &Engine{st: st, rules: set}
}

// Rules 는 엔진이 쓰는 룰 집합(API 노출용).
func (en *Engine) Rules() *rules.Set { return en.rules }

// localSeverityCode 는 로컬 룰 level 원문을 store/콘솔 축약 심각도로 바꾼다.
func localSeverityCode(level string) string {
	switch level {
	case "critical", "crit":
		return contract.SevCrit
	case "high":
		return contract.SevHigh
	case "medium", "med":
		return contract.SevMed
	case "low":
		return contract.SevLow
	}
	return contract.SevMed
}

// Evaluate 는 이벤트 하나를 활성 룰 전부에 대조하고, 매칭된 탐지 목록을 반환한다.
// 센서 로컬 룰 태그(fields.local_rule_id)가 있으면 탐지에 로컬 판정을 함께 싣고,
// 서버 룰이 하나도 안 잡은 이벤트는 "로컬 룰 보고(LOCAL-…)" 탐지로 승격해 콘솔에 보이게 한다
// (AUTO_RESPONSE_DESIGN §5 로컬 태그 수신).
func (en *Engine) Evaluate(e contract.Event) []store.Detection {
	if en == nil || en.rules == nil {
		return nil
	}
	localID := fieldStr(e, "local_rule_id") // ';' 구분 복수 가능
	localLevel := fieldStr(e, "local_level")
	localMode := fieldStr(e, "local_mode")
	var out []store.Detection
	for _, r := range en.rules.Enabled() {
		if !r.Match(&e) {
			continue
		}
		// 베이스라인 룰: 위협이 아니라 활동(Activity)으로 기록. 위협/위험점수 생성 안 함.
		if r.Kind == "baseline" {
			en.st.AddActivity(store.Activity{
				ActivityID:      "ACT-" + e.Common.EventID + "-" + r.ID,
				RuleID:          r.ID,
				RuleName:        r.Name,
				Category:        r.Category,
				Severity:        contract.SevInfo,
				HostID:          e.Common.HostID,
				AttackTechnique: r.Techniques,
				Summary:         r.Name + " · " + activityDetail(e),
			})
			continue
		}
		sev := r.SeverityCode()
		threatID := "THR-" + e.Common.HostID + "-" + e.Common.ProcessGUID
		det := store.Detection{
			DetectionID:     fmt.Sprintf("DET-%s-%s", e.Common.EventID, r.ID),
			RuleID:          r.ID,
			RuleName:        r.Name,
			Severity:        sev,
			Confidence:      r.Confidence,
			HostID:          e.Common.HostID,
			ProcessGUID:     e.Common.ProcessGUID,
			AttackTechnique: r.Techniques,
			MatchedEventID:  e.Common.EventID,
			Tier:            e.Common.Tier,
			LocalRuleID:     localID,
			LocalLevel:      localLevel,
			LocalMode:       localMode,
			ThreatID:        threatID,
			Summary:         r.Name + " · " + activityDetail(e),
		}
		en.st.AddDetection(det)
		en.st.UpsertThreat(store.Threat{
			ThreatID: threatID, Title: r.Name, Severity: sev,
			Status: "new", Source: "host", HostID: e.Common.HostID, Confidence: r.Confidence,
		})
		out = append(out, det)
	}
	// 로컬만 잡고 서버 룰은 침묵한 이벤트: 로컬 룰 보고 탐지로 노출(판정 불일치 추적은
	// rule_id 접두사 LOCAL- 집계로 가능). 번들은 서버 룰의 미러라서 보통은 양쪽이 같이 잡지만,
	// 센서 전용 승격 룰·버전 차이가 있으면 여기로 온다.
	if localID != "" && len(out) == 0 {
		firstID := localID
		if i := strings.IndexByte(firstID, ';'); i >= 0 {
			firstID = firstID[:i]
		}
		sev := localSeverityCode(localLevel)
		threatID := "THR-" + e.Common.HostID + "-" + e.Common.ProcessGUID
		name := "로컬 룰 보고 " + localID
		det := store.Detection{
			DetectionID:    fmt.Sprintf("DET-%s-LOCAL", e.Common.EventID),
			RuleID:         "LOCAL-" + firstID,
			RuleName:       name,
			Severity:       sev,
			HostID:         e.Common.HostID,
			ProcessGUID:    e.Common.ProcessGUID,
			MatchedEventID: e.Common.EventID,
			Tier:           e.Common.Tier,
			LocalRuleID:    localID,
			LocalLevel:     localLevel,
			LocalMode:      localMode,
			ThreatID:       threatID,
			Summary:        name + " · " + activityDetail(e),
		}
		en.st.AddDetection(det)
		en.st.UpsertThreat(store.Threat{
			ThreatID: threatID, Title: name, Severity: sev,
			Status: "new", Source: "host", HostID: e.Common.HostID,
		})
		out = append(out, det)
	}
	return out
}
