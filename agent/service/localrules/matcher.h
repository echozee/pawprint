// localrules/matcher.h
// 로컬 룰 번들의 데이터 모델과 이벤트 대조기.
// 룰 형식(rules/local/localrules.json):
//   when   : 조건 묶음의 배열. 묶음끼리 OR, 묶음 안 조건끼리 AND.
//   unless : 제외 묶음의 배열(같은 구조). 하나라도 맞으면 탐지하지 않는다.
//   조건   : { field, op, value, match }. value 가 배열이면 OR, match=all 이면 AND.
//   op     : equals | contains | startswith | endswith. 비교는 ASCII 대소문자 무시.
// 로드 시점에 값은 전부 소문자로 바꿔 두고, 이벤트 필드는 대조 중 처음 쓸 때 한 번만 소문자화한다.
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "../../common/contract.h"

namespace pawprint {

enum class MatchOp { Equals, Contains, StartsWith, EndsWith };
// Collect 는 탐지가 아니라 수집 등급 승격(T2→T1)만 한다(docs/COLLECTION_TIERS.md).
enum class LocalMode { Tag, Kill, Collect };
enum class KillTarget { Self, Parent, SelfAndParent };

// 조건 하나. values 는 소문자이며 최소 1개.
struct RuleCondition {
    std::string field;
    MatchOp op = MatchOp::Equals;
    std::vector<std::string> values;
    bool matchAll = false;  // true 면 values 전부 일치해야 참
};

// 묶음 = AND 로 묶인 조건들.
using ConditionGroup = std::vector<RuleCondition>;

// 룰에 붙는 로컬 동작.
struct LocalAction {
    LocalMode mode = LocalMode::Tag;
    KillTarget target = KillTarget::Self;
    bool skipSignedParent = true;  // 부모가 서명돼 있으면 부모는 살려 둔다
    bool notify = false;           // 대응 시 사용자 알림
};

struct LocalRule {
    std::string id;
    std::string name;
    std::string level;      // informational/low/medium/high/critical
    std::string technique;  // 예: T1490
    std::string eventType;  // 소문자. 비면 모든 타입
    int confidence = 50;
    std::vector<ConditionGroup> when;
    std::vector<ConditionGroup> unless;
    LocalAction local;
};

// ── 수집 등급제(docs/COLLECTION_TIERS.md) ──────────────────────────────────

// 수집 등급. 값이 작을수록 중요(T0=alert … T3=drop).
enum class Tier { Alert = 0, Core = 1, Context = 2, Drop = 3 };

// 업로드 모드(저장은 등급 무관하게 전부, 업로드만 고른다).
enum class UploadMode { AlertOnly, Core, Full };

// 등급 → 계약 문자열("alert"/"core"/"context"/"drop").
const char* TierName(Tier t);

// 번들의 collection 블록. 등급표·문맥 창·업로드 정책·억제 룰.
// 출처 우선순위: 서버 캐시 번들 → 설치본 동봉 번들 → LoadDefaults()(내장 기본값).
struct CollectionBlock {
    // event_type(소문자) → 기본 등급(Core/Context). 표에 없는 타입은 fallbackTier.
    std::map<std::string, Tier> tierByType;
    Tier fallbackTier = Tier::Drop;

    // T0 발생 시 함께 올릴 T2 문맥 창(같은 프로세스·부모, 초 단위).
    uint32_t contextBeforeSec = 60;
    uint32_t contextAfterSec = 120;

    // 업로드 정책(SQLite 저장소의 업로더가 사용).
    UploadMode uploadMode = UploadMode::Core;
    uint32_t uploadIntervalMs = 5000;

    // 로컬 DB 정리 정책. contextRetentionHours 는 미업로드 T2(문맥) 행의 보관 시간 —
    // 문맥 창(±2분)이 지나면 조사 명령 외에는 쓸 일이 없어 업로드 여부와 무관하게 만료시킨다.
    uint32_t retentionHours = 24;
    uint32_t contextRetentionHours = 72;
    uint64_t dbMaxBytes = 1024ull * 1024 * 1024;  // 1GB

    // 전역 억제 룰(T3 강등). when/unless 문법 재사용, local 블록은 무시한다.
    // 단 T0(로컬 탐지)은 억제보다 우선한다.
    std::vector<LocalRule> suppress;

    // 내장 기본값(§6.2 등급표 + 기본 억제 2종). 구현은 collection/tier.cpp.
    void LoadDefaults();
};

// 번들 전체 정책.
struct LocalPolicy {
    bool enforce = false;              // false 면 kill 룰도 로그만(dry-run)
    uint32_t maxActionsPerHour = 5;    // 초과분은 tag 로 강등
    std::vector<std::string> protectedImages;  // 소문자 파일명. 절대 종료 금지
    bool notify = true;                // 전역 알림 스위치
};

struct LocalBundle {
    std::string version;
    std::string issuedAt;
    LocalPolicy policy;
    CollectionBlock collection;  // 수집 등급제 설정(번들에 없으면 내장 기본값)
    std::vector<LocalRule> rules;
    // 이벤트 타입(소문자) → rules 인덱스. "" 키는 타입 무관 룰.
    std::map<std::string, std::vector<size_t>> byEventType;

    // rules 로부터 byEventType 을 다시 만든다.
    void BuildIndex();
};

// 이벤트 대조기. 상태가 없으므로 어느 스레드에서나 호출 가능.
class RuleMatcher {
public:
    // 번들의 룰 중 이벤트에 맞는 것들을 돌려준다(번들 수명 동안 유효한 포인터).
    static std::vector<const LocalRule*> Evaluate(const LocalBundle& bundle, const Event& ev);

    // 룰 하나를 대조한다(테스트·디버그용).
    static bool MatchRule(const LocalRule& rule, const Event& ev);

    // ASCII 소문자화(비ASCII 바이트는 그대로).
    static std::string ToLowerAscii(const std::string& s);
};

}  // namespace pawprint
