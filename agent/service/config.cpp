// config.cpp
// config.h 구현. 레지스트리 HKLM\SOFTWARE\Pawprint\Sensor 에서 오버라이드를 읽는다.
#include "config.h"
#include "contract.h"  // Event 정의(수집 정책 판정)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <sstream>

namespace pawprint {

namespace {

// 소문자 변환.
std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// CSV 문자열을 소문자 토큰으로 분리(공백 트림).
std::vector<std::string> SplitCsvLower(const std::string& csv) {
    std::vector<std::string> out;
    std::stringstream ss(csv);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        size_t b = tok.find_first_not_of(" \t");
        size_t e = tok.find_last_not_of(" \t");
        if (b == std::string::npos) continue;
        out.push_back(ToLower(tok.substr(b, e - b + 1)));
    }
    return out;
}

// 레지스트리 문자열 값을 읽어 std::string(UTF-8 가정) 으로 돌려준다. 실패 시 fallback.
std::string ReadRegStringA(HKEY root, const wchar_t* subKey, const wchar_t* valueName,
                           const std::string& fallback) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return fallback;
    }
    wchar_t buffer[1024];
    DWORD size = sizeof(buffer);  // 버퍼 크기 명시적 체크
    DWORD type = 0;
    LONG rc = RegQueryValueExW(key, valueName, nullptr, &type,
                               reinterpret_cast<LPBYTE>(buffer), &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ) {
        return fallback;
    }
    // 널 종단 보장 후 UTF-8 로 변환.
    size_t wlen = size / sizeof(wchar_t);
    if (wlen > 0 && buffer[wlen - 1] == L'\0') wlen--;
    int needed = WideCharToMultiByte(CP_UTF8, 0, buffer, (int)wlen, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return fallback;
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, buffer, (int)wlen, &out[0], needed, nullptr, nullptr);
    return out;
}

}  // namespace

void CollectionPolicy::LoadDefaults() {
    disabledTypes.clear();  // 기본: 전체 타입 수집
    // file_event 는 실행/스크립트 계열로 좁혀 폭주를 막는다.
    // .msi(관리 공유 복사, PAW-R-0084)·.vbe(시작 폴더 지속화, PAW-R-0024)와
    // 랜섬웨어 확장자(이름변경 결과 경로, PAW-R-0123)는 승격(collect) 룰이 보려면
    // 이 화이트리스트를 먼저 통과해야 해서 포함한다. 평상시 거의 안 쓰여 볼륨 영향 미미.
    // 랜섬노트 .txt/.html 은 볼륨 폭주 위험으로 제외(노트 커버리지는 .hta 만, COLLECTION_TIERS §3).
    fileExtAllow = {".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd",
                    ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".scr",
                    ".msi", ".vbe",
                    ".locked", ".encrypted", ".encrypt", ".crypted", ".crypt", ".cryp1",
                    ".lockbit", ".abcd", ".akira", ".conti", ".ryk", ".ryuk",
                    ".wncry", ".wcry", ".blackbasta", ".basta", ".play", ".royal",
                    ".hive", ".clop", ".cl0p", ".revil", ".sodinokibi", ".maze",
                    ".egregor", ".darkside", ".blackcat", ".alphv", ".phobos",
                    ".dharma", ".makop", ".medusa", ".8base", ".qilin", ".rhysida"};
}

bool CollectionPolicy::ShouldCollect(const Event& ev) const {
    const std::string type = ToLower(ev.common.event_type);

    // 1) 타입 단위 on/off.
    if (disabledTypes.find(type) != disabledTypes.end()) {
        return false;
    }

    // 2) file_event 는 확장자 화이트리스트(비면 전체 허용).
    if (type == "file_event" && !fileExtAllow.empty()) {
        std::string path;
        for (const auto& f : ev.fields) {
            if (f.key == "file_path" && f.kind == FieldKind::String) {
                path = ToLower(f.strValue);
                break;
            }
        }
        if (path.empty()) return true;  // 경로 불명은 보수적으로 수집
        for (const auto& ext : fileExtAllow) {
            if (path.size() >= ext.size() &&
                path.compare(path.size() - ext.size(), ext.size(), ext) == 0) {
                return true;
            }
        }
        return false;  // 허용 확장자 아님 → 드롭
    }

    return true;
}

void AgentConfig::LoadDefaultsAndOverrides() {
    const wchar_t* kSubKey = L"SOFTWARE\\Pawprint\\Sensor";

    serverBaseUrl = ReadRegStringA(HKEY_LOCAL_MACHINE, kSubKey, L"ServerBaseUrl", serverBaseUrl);
    enrollToken = ReadRegStringA(HKEY_LOCAL_MACHINE, kSubKey, L"EnrollToken", enrollToken);
    serverPublicKeyB64 =
        ReadRegStringA(HKEY_LOCAL_MACHINE, kSubKey, L"ServerPublicKeyB64", serverPublicKeyB64);

    // 수집 정책: 기본값 로드 후 레지스트리 CSV 오버라이드.
    collection.LoadDefaults();
    std::string disabled = ReadRegStringA(HKEY_LOCAL_MACHINE, kSubKey, L"DisabledEventTypes", "");
    if (!disabled.empty()) {
        auto toks = SplitCsvLower(disabled);
        collection.disabledTypes.insert(toks.begin(), toks.end());
    }
    std::string exts = ReadRegStringA(HKEY_LOCAL_MACHINE, kSubKey, L"FileExtAllow", "");
    if (!exts.empty()) {
        collection.fileExtAllow = SplitCsvLower(exts);
    }

    // 로컬 룰 번들 후보 경로.
    localRulesPaths.clear();
    localRulesPaths.push_back(stateDir + L"\\localrules.json");
    std::string manual = ReadRegStringA(HKEY_LOCAL_MACHINE, kSubKey, L"LocalRulesPath", "");
    if (!manual.empty()) {
        int needed = MultiByteToWideChar(CP_UTF8, 0, manual.c_str(), (int)manual.size(), nullptr, 0);
        if (needed > 0) {
            std::wstring w(static_cast<size_t>(needed), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, manual.c_str(), (int)manual.size(), &w[0], needed);
            localRulesPaths.push_back(w);
        }
    }
    {
        wchar_t exePath[MAX_PATH] = {};
        DWORD n = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {  // 잘림(n==MAX_PATH)이면 무시
            std::wstring dir(exePath, n);
            size_t slash = dir.find_last_of(L'\\');
            if (slash != std::wstring::npos) {
                dir.resize(slash);
                localRulesPaths.push_back(dir + L"\\rules\\localrules.json");
            }
        }
    }

    // stateDir 생성(없으면). 실패는 무시(로깅 단계에서 재확인).
    CreateDirectoryW(stateDir.c_str(), nullptr);
}

}  // namespace pawprint
