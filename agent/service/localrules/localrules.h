// localrules/localrules.h
// 로컬 룰 파사드. 번들(JSON) 을 읽어 보관하고 이벤트를 대조한다.
// 번들 출처(우선순위): 서버가 내려준 캐시(C:\ProgramData\Pawprint\localrules.json) →
// 설치본 동봉(<설치 폴더>\rules\localrules.json). 둘 다 실패하면 룰 없이 동작한다.
// 번들 교체는 shared_ptr 스왑이라 대조 중인 스레드와 충돌하지 않는다.
#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "../../common/contract.h"
#include "matcher.h"

namespace pawprint {

// 로컬 탐지 결과 1건.
struct LocalDetection {
    std::string ruleId;
    std::string ruleName;
    std::string severity;        // informational/low/medium/high/critical
    std::string attackTechnique; // 예: T1059.001
    LocalAction action;          // 룰에 붙은 로컬 동작(tag/kill, 대상, 알림)
};

class LocalRules {
public:
    LocalRules() = default;

    // 후보 경로를 순서대로 시도해 첫 성공 번들을 채택한다. 성공 시 true.
    // 실패해도 이전 번들(있으면)은 유지한다.
    bool Load(const std::vector<std::wstring>& candidatePaths);

    // 이벤트 1건을 평가해 매칭 탐지를 돌려준다(없으면 빈 벡터).
    std::vector<LocalDetection> Evaluate(const Event& ev) const;

    // 현재 번들(정책 조회용). 없으면 nullptr.
    std::shared_ptr<const LocalBundle> Bundle() const;

    size_t RuleCount() const;
    std::string Version() const;

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const LocalBundle> bundle_;
};

}  // namespace pawprint
