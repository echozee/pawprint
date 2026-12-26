// collection/tier.h
// 수집 등급 판정기(docs/COLLECTION_TIERS.md §3).
// 이벤트 1건 + 로컬 룰 평가 요약 → T0(alert)/T1(core)/T2(context)/T3(drop) 판정과 통계 집계.
// 판정 순서:
//   1) 로컬 룰 tag/kill 매칭 → T0 (억제보다 우선)
//   2) 억제(suppress) 매칭 → T3
//   3) 로컬 룰 collect 매칭 → 기본 등급이 T2/T3 이어도 T1 로 승격
//   4) 등급표(tierByType) → T1/T2, 표에 없으면 fallbackTier(기본 T3)
// 레지스트리 긴급 오버라이드(CollectionPolicy)는 호출자(main.cpp)가 먼저 적용하고,
// 드롭 시 CountOverrideDrop() 으로 통계만 알려 준다.
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>

#include "../localrules/matcher.h"

namespace pawprint {

// 로컬 룰 평가 요약(등급 판정 입력). main.cpp 가 LocalDetection 목록에서 만든다.
struct LocalMatchSummary {
    bool alert = false;    // tag/kill 룰 매칭 → T0
    bool collect = false;  // collect 룰 매칭 → T1 승격
};

// 누적 통계(센서 기동 후 누계). heartbeat 로 서버에 보고한다.
struct TierStats {
    uint64_t byTier[4] = {};                          // 인덱스 = Tier 값
    std::map<std::string, uint64_t> droppedByType;    // T3 드롭(타입별, 억제·오버라이드 포함)
    uint64_t suppressed = 0;                          // 그중 억제 룰로 드롭된 건수
};

class TierClassifier {
public:
    TierClassifier() = default;

    // 설정 교체(번들 로드/갱신 시). block 은 번들 수명에 묶인 aliasing shared_ptr 도 가능.
    // nullptr 이면 내장 기본값으로 동작한다.
    void SetBlock(std::shared_ptr<const CollectionBlock> block);

    // 이벤트 1건 판정 + 통계 집계. 어느 스레드에서나 호출 가능.
    Tier Classify(const Event& ev, const LocalMatchSummary& summary);

    // 레지스트리 수집 정책(긴급 오버라이드)으로 드롭된 이벤트의 통계 집계.
    void CountOverrideDrop(const std::string& eventTypeLower);

    // 통계 스냅샷(누계).
    TierStats Snapshot() const;

private:
    std::shared_ptr<const CollectionBlock> Block() const;

    mutable std::mutex mutex_;  // block_ 스왑 + stats_ 보호(경합 미미)
    std::shared_ptr<const CollectionBlock> block_;
    TierStats stats_;
};

}  // namespace pawprint
