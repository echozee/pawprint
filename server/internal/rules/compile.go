// compile.go — detection 블록 컴파일러.
//
//	detection:
//	  <selection 이름>:            # "condition" 을 제외한 모든 키. 필드들의 AND.
//	    <field>[|<modifier>...]: 값 또는 [값, ...]   # 목록은 OR (|all 이면 AND)
//	  condition: <식>             # and / or / not / ( ) / 1 of x* / all of x* / 1 of them / all of them
//
// modifier: equals(기본) contains startswith endswith re gt gte lt lte all
// 문자열 비교는 모두 대소문자 무시. 필드명은 contract JSON 이름(image_path 등)과 유형별 fields 키.
package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"pawprint/server/internal/contract"
)

type matcher func(e *contract.Event) bool

// compileDetection 은 detection 맵 전체를 하나의 매처로 만든다.
func compileDetection(det map[string]any) (func(e *contract.Event) bool, error) {
	if len(det) == 0 {
		return nil, errors.New("detection 없음")
	}
	selections := map[string]matcher{}
	var names []string
	var condition string
	for key, val := range det {
		if strings.EqualFold(key, "condition") {
			s, ok := val.(string)
			if !ok {
				return nil, errors.New("condition 은 문자열이어야 함")
			}
			condition = strings.TrimSpace(s)
			continue
		}
		m, err := compileSelection(key, val)
		if err != nil {
			return nil, err
		}
		selections[key] = m
		names = append(names, key)
	}
	if len(selections) == 0 {
		return nil, errors.New("selection 이 하나도 없음")
	}
	if condition == "" {
		if len(selections) == 1 {
			condition = names[0]
		} else {
			return nil, errors.New("selection 이 여럿인데 condition 이 없음")
		}
	}
	p := &condParser{toks: tokenize(condition), sels: selections, names: names}
	m, err := p.parseExpr()
	if err != nil {
		return nil, fmt.Errorf("condition %q: %w", condition, err)
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("condition %q: 남은 토큰 %q", condition, p.toks[p.pos])
	}
	return m, nil
}

// compileSelection 은 selection 맵(필드 → 값)을 AND 매처로 만든다.
func compileSelection(name string, val any) (matcher, error) {
	fields, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("selection %q 는 매핑이어야 함(%T)", name, val)
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("selection %q 가 비어 있음", name)
	}
	var parts []matcher
	for key, v := range fields {
		m, err := compileField(key, v)
		if err != nil {
			return nil, fmt.Errorf("selection %q 의 %q: %w", name, key, err)
		}
		parts = append(parts, m)
	}
	return func(e *contract.Event) bool {
		for _, p := range parts {
			if !p(e) {
				return false
			}
		}
		return true
	}, nil
}

// compileField 는 "field|mod|mod" 키와 값(스칼라/목록)을 매처로 만든다.
func compileField(key string, v any) (matcher, error) {
	segs := strings.Split(key, "|")
	field := strings.TrimSpace(segs[0])
	if field == "" {
		return nil, errors.New("필드명 없음")
	}
	op := "equals"
	all := false
	for _, mod := range segs[1:] {
		switch m := strings.ToLower(strings.TrimSpace(mod)); m {
		case "contains", "startswith", "endswith", "re", "equals", "gt", "gte", "lt", "lte":
			op = m
		case "all":
			all = true
		case "":
		default:
			return nil, fmt.Errorf("알 수 없는 modifier %q", mod)
		}
	}

	values := toList(v)
	if len(values) == 0 {
		return nil, errors.New("값 없음")
	}
	var tests []func(got string, present bool) bool
	for _, raw := range values {
		t, err := compileValue(op, raw)
		if err != nil {
			return nil, err
		}
		tests = append(tests, t)
	}

	return func(e *contract.Event) bool {
		got, present := fieldValue(e, field)
		if all {
			for _, t := range tests {
				if !t(got, present) {
					return false
				}
			}
			return true
		}
		for _, t := range tests {
			if t(got, present) {
				return true
			}
		}
		return false
	}, nil
}

// compileValue 는 연산자 하나 + 기대값 하나를 비교 함수로 만든다.
func compileValue(op string, raw any) (func(got string, present bool) bool, error) {
	// null 값: 필드가 비어 있는지(equals) 검사.
	if raw == nil {
		return func(got string, present bool) bool { return !present || got == "" }, nil
	}
	want := scalarString(raw)
	lw := strings.ToLower(want)
	switch op {
	case "equals":
		return func(got string, _ bool) bool { return strings.ToLower(got) == lw }, nil
	case "contains":
		return func(got string, _ bool) bool { return strings.Contains(strings.ToLower(got), lw) }, nil
	case "startswith":
		return func(got string, _ bool) bool { return strings.HasPrefix(strings.ToLower(got), lw) }, nil
	case "endswith":
		return func(got string, _ bool) bool { return strings.HasSuffix(strings.ToLower(got), lw) }, nil
	case "re":
		re, err := regexp.Compile("(?i)" + want)
		if err != nil {
			return nil, fmt.Errorf("정규식 오류 %q: %w", want, err)
		}
		return func(got string, _ bool) bool { return re.MatchString(got) }, nil
	case "gt", "gte", "lt", "lte":
		n, err := strconv.ParseFloat(strings.TrimSpace(want), 64)
		if err != nil {
			return nil, fmt.Errorf("숫자 비교 값 오류 %q", want)
		}
		return func(got string, present bool) bool {
			if !present {
				return false
			}
			g, err := strconv.ParseFloat(strings.TrimSpace(got), 64)
			if err != nil {
				return false
			}
			switch op {
			case "gt":
				return g > n
			case "gte":
				return g >= n
			case "lt":
				return g < n
			default:
				return g <= n
			}
		}, nil
	}
	return nil, fmt.Errorf("알 수 없는 연산 %q", op)
}

// toList 는 스칼라/목록을 []any 로 통일한다.
func toList(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	default:
		return []any{v}
	}
}

// scalarString 은 YAML 스칼라(문자열/정수/실수/불리언)를 비교용 문자열로 만든다.
func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(v)
	}
}

// fieldValue 는 이벤트에서 필드 값을 문자열로 읽는다. present 는 필드 존재 여부.
func fieldValue(e *contract.Event, name string) (string, bool) {
	c := &e.Common
	switch strings.ToLower(name) {
	case "event_type":
		return string(c.EventType), true
	case "action":
		return c.Action, c.Action != ""
	case "host_id":
		return c.HostID, c.HostID != ""
	case "hostname":
		return c.Hostname, c.Hostname != ""
	case "sensor_version":
		return c.SensorVersion, c.SensorVersion != ""
	case "process_guid":
		return c.ProcessGUID, c.ProcessGUID != ""
	case "parent_process_guid":
		return c.ParentProcessGUID, c.ParentProcessGUID != ""
	case "pid":
		return strconv.FormatUint(uint64(c.PID), 10), true
	case "ppid":
		return strconv.FormatUint(uint64(c.PPID), 10), true
	case "image_path":
		return c.ImagePath, c.ImagePath != ""
	case "command_line":
		return c.CommandLine, c.CommandLine != ""
	case "parent_image_path":
		return c.ParentImagePath, c.ParentImagePath != ""
	case "user":
		return c.User, c.User != ""
	case "user_sid":
		return c.UserSID, c.UserSID != ""
	case "integrity_level":
		return c.IntegrityLevel, c.IntegrityLevel != ""
	case "session_id":
		return strconv.FormatUint(uint64(c.SessionID), 10), true
	case "signature_status":
		return c.SignatureStatus, c.SignatureStatus != ""
	case "sha256":
		return c.SHA256, c.SHA256 != ""
	}
	if e.Fields == nil {
		return "", false
	}
	v, ok := e.Fields[name]
	if !ok {
		return "", false
	}
	if v == nil {
		return "", false
	}
	return scalarString(v), true
}

// ── condition 파서 ─────────────────────────────────────────────────────────

func tokenize(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, ch := range s {
		switch ch {
		case '(', ')':
			flush()
			toks = append(toks, string(ch))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(ch)
		}
	}
	flush()
	return toks
}

type condParser struct {
	toks  []string
	pos   int
	sels  map[string]matcher
	names []string
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) next() string {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

// expr := term ('or' term)*
func (p *condParser) parseExpr() (matcher, error) {
	left, err := p.parseTerm()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseTerm()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(e *contract.Event) bool { return l(e) || r(e) }
	}
	return left, nil
}

// term := factor ('and' factor)*
func (p *condParser) parseTerm() (matcher, error) {
	left, err := p.parseFactor()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseFactor()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(e *contract.Event) bool { return l(e) && r(e) }
	}
	return left, nil
}

// factor := 'not' factor | '(' expr ')' | ('1'|'all'|N) 'of' pattern | ident
func (p *condParser) parseFactor() (matcher, error) {
	t := p.next()
	switch {
	case t == "":
		return nil, errors.New("식이 비어 있음")
	case strings.EqualFold(t, "not"):
		inner, err := p.parseFactor()
		if err != nil {
			return nil, err
		}
		return func(e *contract.Event) bool { return !inner(e) }, nil
	case t == "(":
		inner, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, errors.New("닫는 괄호 없음")
		}
		return inner, nil
	case strings.EqualFold(t, "all") || isNumber(t):
		if !strings.EqualFold(p.next(), "of") {
			return nil, fmt.Errorf("%q 뒤에 of 가 와야 함", t)
		}
		pat := p.next()
		group, err := p.resolveGroup(pat)
		if err != nil {
			return nil, err
		}
		need := len(group)
		if isNumber(t) {
			need, _ = strconv.Atoi(t)
			if need < 1 {
				need = 1
			}
		}
		return func(e *contract.Event) bool {
			hit := 0
			for _, m := range group {
				if m(e) {
					hit++
					if hit >= need {
						return true
					}
				}
			}
			return false
		}, nil
	case t == ")" || strings.EqualFold(t, "and") || strings.EqualFold(t, "or") || strings.EqualFold(t, "of"):
		return nil, fmt.Errorf("예상치 못한 토큰 %q", t)
	}
	m, ok := p.sels[t]
	if !ok {
		return nil, fmt.Errorf("정의되지 않은 selection %q", t)
	}
	return m, nil
}

// resolveGroup 은 'them' 또는 'prefix*' 패턴에 해당하는 selection 매처 목록을 돌려준다.
func (p *condParser) resolveGroup(pat string) ([]matcher, error) {
	if pat == "" {
		return nil, errors.New("of 뒤에 대상이 없음")
	}
	var out []matcher
	if strings.EqualFold(pat, "them") {
		for _, n := range p.names {
			out = append(out, p.sels[n])
		}
	} else if strings.HasSuffix(pat, "*") {
		prefix := strings.TrimSuffix(pat, "*")
		for _, n := range p.names {
			if strings.HasPrefix(n, prefix) {
				out = append(out, p.sels[n])
			}
		}
	} else if m, ok := p.sels[pat]; ok {
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("패턴 %q 에 맞는 selection 없음", pat)
	}
	return out, nil
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}
