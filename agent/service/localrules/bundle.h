// localrules/bundle.h
// 로컬 룰 번들(JSON) 로더. 파일 → LocalBundle. 깨진 룰은 건너뛰고 경고로 남긴다.
// 번들 전체가 깨졌거나(JSON 오류, rules 없음) 파일을 못 읽으면 ok=false.
#pragma once

#include <string>
#include <vector>

#include "matcher.h"

namespace pawprint {

struct BundleLoadResult {
    bool ok = false;
    std::string error;                  // ok=false 일 때 사유
    std::vector<std::string> warnings;  // 건너뛴 룰 등
    size_t loaded = 0;                  // 채택된 룰 수
    size_t skipped = 0;                 // 건너뛴 룰 수
};

// JSON 텍스트를 번들로 파싱한다. 성공 시 out 이 채워지고 인덱스까지 구성된다.
BundleLoadResult ParseLocalBundle(const std::string& jsonText, LocalBundle& out);

// 파일을 읽어 파싱한다. 크기 상한(4MB) 초과·읽기 실패는 ok=false.
BundleLoadResult LoadLocalBundleFromFile(const std::wstring& path, LocalBundle& out);

}  // namespace pawprint
