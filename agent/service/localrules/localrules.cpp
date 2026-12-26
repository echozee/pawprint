// localrules/localrules.cpp
// localrules.h 구현. 로드 결과·경고는 서비스 로그에 남긴다.
#include "localrules.h"

#include "bundle.h"
#include "../../common/logging.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace pawprint {

namespace {

// 로그용 wide → UTF-8 변환(경로 출력).
std::string PathForLog(const std::wstring& w) {
    if (w.empty()) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                     nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return std::string("<path>");
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], needed,
                        nullptr, nullptr);
    return out;
}

}  // namespace

bool LocalRules::Load(const std::vector<std::wstring>& candidatePaths) {
    for (const auto& path : candidatePaths) {
        if (path.empty()) continue;
        auto bundle = std::make_shared<LocalBundle>();
        BundleLoadResult res = LoadLocalBundleFromFile(path, *bundle);
        if (!res.ok) {
            PAW_LOG_INFO("local rules: %s not used (%s)", PathForLog(path).c_str(), res.error.c_str());
            continue;
        }
        for (const auto& w : res.warnings) {
            PAW_LOG_WARN("local rules: %s", w.c_str());
        }
        size_t killCount = 0;
        for (const auto& r : bundle->rules) {
            if (r.local.mode == LocalMode::Kill) killCount++;
        }
        PAW_LOG_INFO("local rules loaded: %s version=%s rules=%zu (kill=%zu, skipped=%zu) enforce=%d",
                     PathForLog(path).c_str(), bundle->version.c_str(), res.loaded, killCount,
                     res.skipped, bundle->policy.enforce ? 1 : 0);
        std::lock_guard<std::mutex> lock(mutex_);
        bundle_ = std::move(bundle);
        return true;
    }
    PAW_LOG_WARN("local rules: no bundle loaded; running without local rules");
    return false;
}

std::shared_ptr<const LocalBundle> LocalRules::Bundle() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return bundle_;
}

size_t LocalRules::RuleCount() const {
    auto b = Bundle();
    return b ? b->rules.size() : 0;
}

std::string LocalRules::Version() const {
    auto b = Bundle();
    return b ? b->version : std::string();
}

std::vector<LocalDetection> LocalRules::Evaluate(const Event& ev) const {
    std::vector<LocalDetection> out;
    auto b = Bundle();
    if (!b) return out;
    for (const LocalRule* r : RuleMatcher::Evaluate(*b, ev)) {
        if (!r) continue;
        LocalDetection d;
        d.ruleId = r->id;
        d.ruleName = r->name;
        d.severity = r->level;
        d.attackTechnique = r->technique;
        d.action = r->local;
        out.push_back(std::move(d));
    }
    return out;
}

}  // namespace pawprint
