// enrich/enrich.cpp
// enrich.h 구현. BCrypt(SHA-256), WinVerifyTrust(Authenticode 내장 + 카탈로그), LookupAccountSid,
// 프로세스 캐시(OpenProcess/QueryFullProcessImageName/OpenProcessToken), 경로 정규화(QueryDosDevice).
#include "enrich.h"
#include "../../common/logging.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <sddl.h>
#include <rpc.h>
#include <string.h>
#include <vector>

namespace pawprint {

namespace {

// 프로세스 캐시 상한. 종료 이벤트를 놓친 pid 가 쌓이는 것을 막는다(초과 시 비우고 재조회).
constexpr size_t PROC_CACHE_MAX = 20000;
// 장치 맵 재생성 최소 간격(ms). 매핑 실패가 반복돼도 QueryDosDevice 를 난사하지 않는다.
constexpr unsigned long long DEVICE_REFRESH_MIN_MS = 5000;
// 토큰 정보 버퍼 상한(바이트). TOKEN_USER 는 보통 수십 바이트.
constexpr DWORD TOKEN_INFO_MAX = 4096;

// UTF-8 → UTF-16.
std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], needed);
    return out;
}

// UTF-16 → UTF-8.
std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return std::string();
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &out[0], needed, nullptr, nullptr);
    return out;
}

// 대소문자 무시 접두 비교.
bool StartsWithCI(const std::string& s, const char* prefix) {
    size_t n = strlen(prefix);
    return s.size() >= n && _strnicmp(s.c_str(), prefix, n) == 0;
}

// WinVerifyTrust 반환값 → 계약 signature_status 문자열.
std::string MapTrustStatus(LONG status) {
    switch (status) {
        case 0:  // ERROR_SUCCESS
            return "valid";
        case TRUST_E_NOSIGNATURE:
            return "unsigned";
        case TRUST_E_EXPLICIT_DISTRUST:
        case CERT_E_UNTRUSTEDROOT:
            return "distrusted";
        case CERT_E_EXPIRED:
            return "expired";
        case CERT_E_REVOKED:
            return "revoked";
        default:
            return "error";
    }
}

// BCrypt 알고리즘 핸들 RAII.
class BCryptAlg {
public:
    BCryptAlg() : handle_(nullptr) {}
    ~BCryptAlg() { if (handle_) BCryptCloseAlgorithmProvider(handle_, 0); }
    NTSTATUS Open() {
        return BCryptOpenAlgorithmProvider(&handle_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    }
    BCRYPT_ALG_HANDLE get() const { return handle_; }
    BCryptAlg(const BCryptAlg&) = delete;
    BCryptAlg& operator=(const BCryptAlg&) = delete;
private:
    BCRYPT_ALG_HANDLE handle_;
};

// BCrypt 해시 핸들 RAII.
class BCryptHash {
public:
    BCryptHash() : handle_(nullptr) {}
    ~BCryptHash() { if (handle_) BCryptDestroyHash(handle_); }
    BCRYPT_HASH_HANDLE* addr() { return &handle_; }
    BCRYPT_HASH_HANDLE get() const { return handle_; }
    BCryptHash(const BCryptHash&) = delete;
    BCryptHash& operator=(const BCryptHash&) = delete;
private:
    BCRYPT_HASH_HANDLE handle_;
};

// 카탈로그 관리자 컨텍스트 RAII.
class CatAdmin {
public:
    CatAdmin() : handle_(nullptr) {}
    ~CatAdmin() { if (handle_) CryptCATAdminReleaseContext(handle_, 0); }
    bool Acquire() {
        return CryptCATAdminAcquireContext2(&handle_, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != FALSE;
    }
    HCATADMIN get() const { return handle_; }
    CatAdmin(const CatAdmin&) = delete;
    CatAdmin& operator=(const CatAdmin&) = delete;
private:
    HCATADMIN handle_;
};

// 카탈로그 정보 컨텍스트 RAII(관리자 컨텍스트에 종속).
class CatInfo {
public:
    CatInfo(HCATADMIN admin, HCATINFO info) : admin_(admin), handle_(info) {}
    ~CatInfo() { if (handle_) CryptCATAdminReleaseCatalogContext(admin_, handle_, 0); }
    bool valid() const { return handle_ != nullptr; }
    HCATINFO get() const { return handle_; }
    CatInfo(const CatInfo&) = delete;
    CatInfo& operator=(const CatInfo&) = delete;
private:
    HCATADMIN admin_;
    HCATINFO handle_;
};

}  // namespace

// ── 초기화 / 장치 맵 ──────────────────────────────────────────────────────

void Enricher::Initialize() {
    // SystemRoot(예: C:\Windows). 실패 시 기본값.
    wchar_t winDir[MAX_PATH];
    UINT n = GetWindowsDirectoryW(winDir, MAX_PATH);  // 버퍼 크기 명시적 체크
    if (n > 0 && n < MAX_PATH) {
        systemRoot_ = WideToUtf8(std::wstring(winDir, n));
    } else {
        systemRoot_ = "C:\\Windows";
    }
    RefreshDeviceMap(true);
    PAW_LOG_INFO("enricher ready: systemRoot=%s devices=%zu", systemRoot_.c_str(), deviceMap_.size());
}

void Enricher::RefreshDeviceMap(bool force) {
    ScopedLock guard(deviceLock_);
    unsigned long long now = GetTickCount64();
    if (!force && lastDeviceRefreshTick_ != 0 &&
        now - lastDeviceRefreshTick_ < DEVICE_REFRESH_MIN_MS) {
        return;  // 너무 잦은 재생성 억제
    }
    lastDeviceRefreshTick_ = now;

    std::vector<std::pair<std::string, std::string>> fresh;
    for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
        wchar_t drive[3] = { letter, L':', L'\0' };
        wchar_t target[512];
        DWORD got = QueryDosDeviceW(drive, target, 512);  // 버퍼 크기 명시적 체크
        if (got == 0) continue;
        // 결과는 널로 끝나는 문자열 목록. 첫 항목만 사용.
        std::wstring dev(target);
        if (dev.empty()) continue;
        fresh.emplace_back(WideToUtf8(dev), WideToUtf8(std::wstring(drive)));
    }
    deviceMap_.swap(fresh);
}

// ── 경로 정규화 ──────────────────────────────────────────────────────────

std::string Enricher::NormalizePath(const std::string& p) {
    if (p.empty()) return p;

    // "\??\" 또는 "\\?\" 접두 → 제거. "\??\UNC\srv\share" 는 UNC 로.
    if (StartsWithCI(p, "\\??\\") || StartsWithCI(p, "\\\\?\\")) {
        std::string rest = p.substr(4);
        if (StartsWithCI(rest, "UNC\\")) {
            return "\\\\" + rest.substr(4);
        }
        return rest;
    }
    // "\SystemRoot" → 실제 Windows 디렉터리.
    if (StartsWithCI(p, "\\SystemRoot")) {
        const size_t n = strlen("\\SystemRoot");
        if (p.size() == n || p[n] == '\\') {
            return systemRoot_ + p.substr(n);
        }
    }
    // 네트워크 리다이렉터.
    if (StartsWithCI(p, "\\Device\\Mup\\")) {
        return "\\\\" + p.substr(strlen("\\Device\\Mup\\"));
    }
    // 볼륨 장치 → 드라이브 문자. 실패하면 맵을 한 번 갱신하고 재시도(USB 등 새 볼륨).
    if (StartsWithCI(p, "\\Device\\")) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            {
                ScopedLock guard(deviceLock_);
                for (const auto& entry : deviceMap_) {
                    const std::string& dev = entry.first;
                    if (StartsWithCI(p, dev.c_str()) &&
                        (p.size() == dev.size() || p[dev.size()] == '\\')) {
                        return entry.second + p.substr(dev.size());
                    }
                }
            }
            if (attempt == 0) RefreshDeviceMap(false);
        }
    }
    return p;  // 모르는 형식은 그대로
}

std::string Enricher::NormalizeRegistryKey(const std::string& k) {
    if (k.empty()) return k;
    if (StartsWithCI(k, "\\REGISTRY\\MACHINE")) {
        const size_t n = strlen("\\REGISTRY\\MACHINE");
        if (k.size() == n || k[n] == '\\') return "HKLM" + k.substr(n);
    }
    if (StartsWithCI(k, "\\REGISTRY\\USER")) {
        const size_t n = strlen("\\REGISTRY\\USER");
        if (k.size() == n || k[n] == '\\') return "HKU" + k.substr(n);
    }
    return k;
}

// ── 프로세스 조회 ─────────────────────────────────────────────────────────

std::string Enricher::QueryProcessImage(uint32_t pid) {
    UniqueHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc.valid()) return std::string();  // 에러 처리: 이미 종료되었거나 접근 불가
    wchar_t buf[1024];
    DWORD len = static_cast<DWORD>(_countof(buf));  // 버퍼 크기 명시적 체크
    if (!QueryFullProcessImageNameW(proc.get(), 0, buf, &len) || len == 0) {
        return std::string();
    }
    return WideToUtf8(std::wstring(buf, len));
}

std::string Enricher::QueryProcessUserSid(uint32_t pid) {
    UniqueHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc.valid()) return std::string();

    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(proc.get(), TOKEN_QUERY, &rawToken) || rawToken == nullptr) {
        return std::string();
    }
    UniqueHandle token(rawToken);

    DWORD needed = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
    if (needed == 0 || needed > TOKEN_INFO_MAX) {
        return std::string();  // 에러 처리: 크기 이상
    }
    std::vector<unsigned char> buf(needed);
    if (!GetTokenInformation(token.get(), TokenUser, buf.data(), needed, &needed)) {
        return std::string();
    }
    const TOKEN_USER* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());

    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(tu->User.Sid, &sidStr) || sidStr == nullptr) {
        return std::string();
    }
    UniqueLocalMem sidMem(sidStr);  // LocalFree 는 RAII 로
    return WideToUtf8(std::wstring(sidStr));
}

Enricher::ProcessInfo& Enricher::LookupProcessLocked(uint32_t pid) {
    auto it = procCache_.find(pid);
    if (it != procCache_.end()) {
        return it->second;
    }
    if (procCache_.size() >= PROC_CACHE_MAX) {
        procCache_.clear();  // 종료 이벤트를 놓친 항목 누적 방지
    }
    ProcessInfo info;
    if (pid == 4) {
        info.imagePath = "System";  // 커널 자체. OpenProcess 불가
    } else if (pid != 0) {
        info.imagePath = NormalizePath(QueryProcessImage(pid));
        info.userSid = QueryProcessUserSid(pid);
        if (!info.userSid.empty()) {
            info.userName = LookupSidName(info.userSid);
        }
    }
    info.guid = NewUuid();  // 생성 이벤트를 못 본 프로세스 → 서비스 발급 UUID
    return procCache_.emplace(pid, std::move(info)).first->second;
}

// ── 1단계 보강(즉시) ──────────────────────────────────────────────────────

void Enricher::EnrichImmediate(Event& ev) {
    EventCommon& c = ev.common;

    // 1) 경로 정규화(공통 + 타입별 필드).
    c.image_path = NormalizePath(c.image_path);
    c.parent_image_path = NormalizePath(c.parent_image_path);
    for (auto& f : ev.fields) {
        if (f.kind != FieldKind::String) continue;
        if (f.key == "target_image" || f.key == "module_path" ||
            f.key == "file_path" || f.key == "old_file_path") {
            f.strValue = NormalizePath(f.strValue);
        } else if (f.key == "registry_key") {
            f.strValue = NormalizeRegistryKey(f.strValue);
        }
    }

    const bool isCreate = (c.event_type == "process_create");
    const bool isTerminate = (c.event_type == "process_terminate");

    ScopedLock guard(cacheLock_);

    if (isCreate) {
        // 2) 새 프로세스를 캐시에 등록(PID 재사용 시 덮어씀).
        //    커널(포맷 v2)이 준 user_sid/integrity_level 이 있으면 신뢰 뿌리로 우선 사용하고,
        //    비어 있을 때만(구 드라이버·토큰 조회 실패) 지금 살아 있는 프로세스의 토큰을 읽는다.
        ProcessInfo info;
        info.imagePath = c.image_path;
        info.guid = c.process_guid.empty() ? NewUuid() : c.process_guid;
        info.userSid = c.user_sid.empty() ? QueryProcessUserSid(c.pid) : c.user_sid;
        if (!info.userSid.empty()) {
            info.userName = LookupSidName(info.userSid);
        }
        info.integrity = c.integrity_level;
        c.process_guid = info.guid;
        c.user_sid = info.userSid;
        c.user = info.userName;
        procCache_[c.pid] = std::move(info);

        // 3) 부모 정보(이미지, GUID). 커널이 parent_image_path 를 줬으면(v2) 그대로 두고 GUID 만 보완.
        if (c.ppid != 0) {
            ProcessInfo& parent = LookupProcessLocked(c.ppid);
            if (c.parent_image_path.empty()) c.parent_image_path = parent.imagePath;
            if (c.parent_process_guid.empty()) c.parent_process_guid = parent.guid;
        }
        return;
    }

    // 4) 그 외 타입: 행위자(pid) 정보로 빈 공통 필드를 채운다.
    ProcessInfo& actor = LookupProcessLocked(c.pid);
    if (c.process_guid.empty()) c.process_guid = actor.guid;
    if (c.image_path.empty()) c.image_path = actor.imagePath;
    if (c.user_sid.empty()) {
        c.user_sid = actor.userSid;
        c.user = actor.userName;
    }
    if (c.integrity_level.empty()) c.integrity_level = actor.integrity;
    if (isTerminate) {
        procCache_.erase(c.pid);
    }
}

// ── 2단계 보강(배치) ──────────────────────────────────────────────────────

void Enricher::Enrich(Event& ev) {
    EventCommon& c = ev.common;

    // 1) 식별 공통 필드. event_id 는 로컬 자동 대응이 보고 ID(LOCAL-<event_id>-…)로 먼저
    //    확정해 둘 수 있으므로 비어 있을 때만 새로 만든다.
    if (c.event_id.empty()) c.event_id = NewUuid();
    c.host_id = host_.hostId;
    c.hostname = host_.hostname;
    c.sensor_version = host_.sensorVersion;

    // 2) process_guid 폴백(1단계를 거치지 않은 이벤트, 예: ETW).
    if (c.process_guid.empty()) {
        c.process_guid = NewUuid();
    }

    // 3) 사용자 이름(SID 만 있고 이름이 비어 있으면).
    if (!c.user_sid.empty() && c.user.empty()) {
        c.user = LookupSidName(c.user_sid);
    }

    // 4) 이미지 해시 + 서명(process_create 만. image_load 의 image_path 는 행위자 프로세스라 모듈 해시가 아님).
    bool needHash = (c.event_type == "process_create");
    if (needHash && !c.image_path.empty()) {
        std::string key = c.image_path;
        {
            ScopedLock guard(cacheLock_);
            auto it = imageCache_.find(key);
            if (it != imageCache_.end()) {
                c.sha256 = it->second.first;
                if (c.signature_status == "unchecked") {
                    c.signature_status = it->second.second;
                }
                return;
            }
        }
        // 캐시 미스: 계산(락 밖, 비용 큼).
        std::wstring widePath = Utf8ToWide(c.image_path);
        std::string sha = ComputeFileSha256(widePath);
        std::string sig = VerifyAuthenticode(widePath);
        c.sha256 = sha;
        if (c.signature_status == "unchecked" && !sig.empty()) {
            c.signature_status = sig;
        }
        ScopedLock guard(cacheLock_);
        imageCache_[key] = std::make_pair(sha, sig);
    }
}

// ── 유틸 ─────────────────────────────────────────────────────────────────

std::string Enricher::NewUuid() {
    UUID uuid;
    if (UuidCreate(&uuid) != RPC_S_OK) {
        return std::string();
    }
    RPC_CSTR str = nullptr;
    if (UuidToStringA(&uuid, &str) != RPC_S_OK || str == nullptr) {
        return std::string();
    }
    std::string out(reinterpret_cast<char*>(str));
    RpcStringFreeA(&str);
    return out;
}

std::string Enricher::ComputeFileSha256(const std::wstring& path) {
    if (path.empty()) return std::string();

    UniqueFileHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file.valid()) {
        return std::string();  // 에러 처리: 열기 실패
    }

    BCryptAlg alg;
    if (!BCRYPT_SUCCESS(alg.Open())) return std::string();

    // 해시 객체 버퍼 크기 조회.
    DWORD objLen = 0, cb = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(alg.get(), BCRYPT_OBJECT_LENGTH,
                                          (PUCHAR)&objLen, sizeof(objLen), &cb, 0))) {
        return std::string();
    }
    std::vector<UCHAR> hashObj(objLen);

    BCryptHash hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg.get(), hash.addr(), hashObj.data(), objLen,
                                         nullptr, 0, 0))) {
        return std::string();
    }

    // 파일을 청크로 읽어 해시 갱신(버퍼 크기 명시적 체크).
    const DWORD CHUNK = 64 * 1024;
    std::vector<UCHAR> buffer(CHUNK);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file.get(), buffer.data(), CHUNK, &read, nullptr)) {
            return std::string();
        }
        if (read == 0) break;
        if (!BCRYPT_SUCCESS(BCryptHashData(hash.get(), buffer.data(), read, 0))) {
            return std::string();
        }
    }

    // 해시 길이 32바이트(SHA-256).
    DWORD hashLen = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(alg.get(), BCRYPT_HASH_LENGTH,
                                          (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0)) ||
        hashLen == 0 || hashLen > 64) {
        return std::string();
    }
    std::vector<UCHAR> digest(hashLen);
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash.get(), digest.data(), hashLen, 0))) {
        return std::string();
    }

    // hex 인코딩.
    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(hashLen * 2);
    for (DWORD i = 0; i < hashLen; ++i) {
        out.push_back(HEX[digest[i] >> 4]);
        out.push_back(HEX[digest[i] & 0xF]);
    }
    return out;
}

std::string Enricher::VerifyAuthenticode(const std::wstring& path) {
    if (path.empty()) return "unchecked";

    bool noSignature = false;
    std::string embedded = VerifyEmbeddedSignature(path, noSignature);
    if (!noSignature) {
        return embedded;  // 내장 서명이 있으면 그 결과가 최종
    }
    // 내장 서명 없음 → 시스템 카탈로그에서 찾는다.
    return VerifyCatalogSignature(path);
}

std::string Enricher::VerifyEmbeddedSignature(const std::wstring& path, bool& noSignature) {
    noSignature = false;

    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    GUID actionId = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA trustData = {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(nullptr, &actionId, &trustData);

    // 상태 해제(반드시 CLOSE 로 핸들 정리).
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &actionId, &trustData);

    if (status == TRUST_E_NOSIGNATURE) {
        noSignature = true;
    }
    return MapTrustStatus(status);
}

std::string Enricher::VerifyCatalogSignature(const std::wstring& path) {
    UniqueFileHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, 0, nullptr));
    if (!file.valid()) {
        return "error";  // 에러 처리: 파일 열기 실패
    }

    CatAdmin admin;
    if (!admin.Acquire()) {
        return "error";
    }

    // 파일 해시(SHA-256) 계산. 첫 호출로 필요 길이를 얻는다.
    DWORD hashLen = 0;
    CryptCATAdminCalcHashFromFileHandle2(admin.get(), file.get(), &hashLen, nullptr, 0);
    if (hashLen == 0 || hashLen > 64) {
        return "error";  // 버퍼 크기 명시적 체크
    }
    std::vector<BYTE> hash(hashLen);
    if (!CryptCATAdminCalcHashFromFileHandle2(admin.get(), file.get(), &hashLen, hash.data(), 0)) {
        return "error";
    }

    // 해시로 카탈로그 검색. 없으면 진짜 미서명.
    CatInfo info(admin.get(), CryptCATAdminEnumCatalogFromHash(admin.get(), hash.data(), hashLen, 0, nullptr));
    if (!info.valid()) {
        return "unsigned";
    }
    CATALOG_INFO catalog = {};
    catalog.cbStruct = sizeof(catalog);
    if (!CryptCATCatalogInfoFromContext(info.get(), &catalog, 0)) {
        return "error";
    }

    // 멤버 태그 = 해시 hex(대문자).
    static const wchar_t* HEXW = L"0123456789ABCDEF";
    std::wstring memberTag;
    memberTag.reserve(hashLen * 2);
    for (DWORD i = 0; i < hashLen; ++i) {
        memberTag.push_back(HEXW[hash[i] >> 4]);
        memberTag.push_back(HEXW[hash[i] & 0xF]);
    }

    WINTRUST_CATALOG_INFO catInfo = {};
    catInfo.cbStruct = sizeof(catInfo);
    catInfo.pcwszCatalogFilePath = catalog.wszCatalogFile;
    catInfo.pcwszMemberFilePath = path.c_str();
    catInfo.pcwszMemberTag = memberTag.c_str();
    catInfo.hMemberFile = file.get();
    catInfo.pbCalculatedFileHash = hash.data();
    catInfo.cbCalculatedFileHash = hashLen;
    catInfo.hCatAdmin = admin.get();

    GUID actionId = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA trustData = {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_CATALOG;
    trustData.pCatalog = &catInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(nullptr, &actionId, &trustData);
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &actionId, &trustData);

    return MapTrustStatus(status);
}

std::string Enricher::LookupSidName(const std::string& sidString) {
    if (sidString.empty()) return std::string();

    PSID sid = nullptr;
    if (!ConvertStringSidToSidA(sidString.c_str(), &sid) || sid == nullptr) {
        return std::string();
    }
    // LocalFree 는 RAII 로.
    UniqueLocalMem sidMem(sid);

    char name[256];
    char domain[256];
    DWORD nameLen = sizeof(name);     // 버퍼 크기 명시적 체크
    DWORD domainLen = sizeof(domain);
    SID_NAME_USE use;
    if (!LookupAccountSidA(nullptr, sid, name, &nameLen, domain, &domainLen, &use)) {
        return std::string();
    }
    std::string result;
    if (domain[0] != '\0') {
        result = std::string(domain) + "\\" + name;
    } else {
        result = name;
    }
    return result;
}

}  // namespace pawprint
