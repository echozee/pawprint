// localrules/rules_selftest.cpp
// 로컬 룰 번들 검증 도구(PawRulesTest.exe). 서비스와 같은 로더·매처로 번들을 읽고
// 합성 이벤트를 대조해 기대 결과와 비교한다. 빌드 게이트 겸 룰 작성자 검사 도구.
//   PawRulesTest.exe <localrules.json>
// 종료 코드: 0 전부 통과, 1 로드 실패, 2 케이스 실패.
#include <cstdio>
#include <string>
#include <vector>

#include "bundle.h"
#include "matcher.h"
#include "../collection/tier.h"

using namespace pawprint;

namespace {

Event Proc(const std::string& image, const std::string& cmd, const std::string& parent,
           const std::string& sig = "valid") {
    Event ev;
    ev.common.event_type = "process_create";
    ev.common.pid = 1234;
    ev.common.image_path = image;
    ev.common.command_line = cmd;
    ev.common.parent_image_path = parent;
    ev.common.signature_status = sig;
    ev.common.integrity_level = "Medium";
    return ev;
}

Event Access(const std::string& image, const std::string& target, const std::string& access,
             const std::string& sig) {
    Event ev;
    ev.common.event_type = "process_access";
    ev.common.image_path = image;
    ev.common.signature_status = sig;
    ev.fields.push_back(FieldEntry::Str("target_image", target));
    ev.fields.push_back(FieldEntry::Str("access", access));
    return ev;
}

Event Reg(const std::string& image, const std::string& op, const std::string& key,
          const std::string& value) {
    Event ev;
    ev.common.event_type = "registry_event";
    ev.common.image_path = image;
    ev.fields.push_back(FieldEntry::Str("registry_operation", op));
    ev.fields.push_back(FieldEntry::Str("registry_key", key));
    ev.fields.push_back(FieldEntry::Str("registry_value", value));
    return ev;
}

// image_load 합성 이벤트(수집 등급 테스트용).
Event Module(const std::string& modulePath, const std::string& sig, uint32_t pid = 1234) {
    Event ev;
    ev.common.event_type = "image_load";
    ev.common.pid = pid;
    ev.common.image_path = "C:\\Windows\\explorer.exe";
    ev.common.signature_status = sig;
    ev.fields.push_back(FieldEntry::Str("module_path", modulePath));
    return ev;
}

// file_event 합성 이벤트.
Event FileEv(const std::string& op, const std::string& path) {
    Event ev;
    ev.common.event_type = "file_event";
    ev.common.pid = 1234;
    ev.common.image_path = "C:\\Temp\\a.exe";
    ev.fields.push_back(FieldEntry::Str("file_operation", op));
    ev.fields.push_back(FieldEntry::Str("file_path", path));
    return ev;
}

struct Case {
    const char* name;
    Event ev;
    const char* expectRule;  // nullptr 이면 아무 탐지 룰(tag/kill)도 맞지 않아야 함
};

bool Hit(const std::vector<const LocalRule*>& hits, const char* id) {
    for (const LocalRule* r : hits) {
        if (r && r->id == id) return true;
    }
    return false;
}

// 로컬 룰 매칭 결과 → 등급 판정 입력 요약(main.cpp OnEvent 와 같은 규칙).
LocalMatchSummary Summarize(const std::vector<const LocalRule*>& hits) {
    LocalMatchSummary s;
    for (const LocalRule* r : hits) {
        if (!r) continue;
        if (r->local.mode == LocalMode::Collect) s.collect = true;
        else s.alert = true;
    }
    return s;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: PawRulesTest.exe <localrules.json>\n");
        return 1;
    }
    LocalBundle bundle;
    BundleLoadResult res = LoadLocalBundleFromFile(argv[1], bundle);
    if (!res.ok) {
        std::fprintf(stderr, "load failed: %s\n", res.error.c_str());
        return 1;
    }
    for (const auto& w : res.warnings) std::fprintf(stderr, "warning: %s\n", w.c_str());
    size_t kill = 0, collect = 0;
    for (const auto& r : bundle.rules) {
        if (r.local.mode == LocalMode::Kill) kill++;
        if (r.local.mode == LocalMode::Collect) collect++;
    }
    std::printf("bundle %s: rules=%zu kill=%zu collect=%zu skipped=%zu enforce=%d protected=%zu\n",
                bundle.version.c_str(), res.loaded, kill, collect, res.skipped,
                bundle.policy.enforce ? 1 : 0, bundle.policy.protectedImages.size());
    std::printf("collection: tiers=%zu fallback=%s suppress=%zu upload=%s interval=%ums window=-%us/+%us\n",
                bundle.collection.tierByType.size(), TierName(bundle.collection.fallbackTier),
                bundle.collection.suppress.size(),
                bundle.collection.uploadMode == UploadMode::AlertOnly ? "alert_only"
                : bundle.collection.uploadMode == UploadMode::Full ? "full" : "core",
                bundle.collection.uploadIntervalMs,
                bundle.collection.contextBeforeSec, bundle.collection.contextAfterSec);

    const std::vector<Case> cases = {
        {"vssadmin delete shadows", Proc("C:\\Windows\\System32\\vssadmin.exe", "vssadmin delete shadows /all /quiet", "C:\\Users\\a\\evil.exe"), "PAW-R-0120"},
        {"vssadmin list (benign)", Proc("C:\\Windows\\System32\\vssadmin.exe", "vssadmin list shadows", "C:\\Windows\\System32\\cmd.exe"), nullptr},
        {"wmic shadowcopy delete", Proc("C:\\Windows\\System32\\wbem\\WMIC.exe", "wmic shadowcopy delete", "C:\\x.exe"), "PAW-R-0120"},
        {"powershell Remove-WmiObject", Proc("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Get-WmiObject Win32_ShadowCopy | Remove-WmiObject", "C:\\x.exe"), "PAW-R-0120"},
        {"bcdedit safeboot", Proc("C:\\Windows\\System32\\bcdedit.exe", "bcdedit /set {default} safeboot network", "C:\\x.exe"), "PAW-R-0121"},
        {"bcdedit enum (benign)", Proc("C:\\Windows\\System32\\bcdedit.exe", "bcdedit /enum", "C:\\Windows\\System32\\cmd.exe"), nullptr},
        {"wbadmin delete catalog", Proc("C:\\Windows\\System32\\wbadmin.exe", "wbadmin delete catalog -quiet", "C:\\x.exe"), "PAW-R-0124"},
        {"wbadmin keepVersions (unless)", Proc("C:\\Windows\\System32\\wbadmin.exe", "wbadmin delete backup -keepVersions:3", "C:\\x.exe"), nullptr},
        {"comsvcs MiniDump", Proc("C:\\Windows\\System32\\rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\l.dmp full", "C:\\x.exe"), "PAW-R-0060"},
        {"ntdsutil ifm", Proc("C:\\Windows\\System32\\ntdsutil.exe", "ntdsutil \"ac i ntds\" \"ifm\" \"create full c:\\t\" q q", "C:\\Windows\\System32\\cmd.exe"), "PAW-R-0063"},
        {"lsass unsigned 0x1410", Access("C:\\Temp\\mimi.exe", "C:\\Windows\\System32\\lsass.exe", "0x1410", "unsigned"), "PAW-R-0061"},
        {"lsass signed (no hit)", Access("C:\\Temp\\tool.exe", "C:\\Windows\\System32\\lsass.exe", "0x1410", "valid"), nullptr},
        {"lsass MsMpEng (unless)", Access("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", "C:\\Windows\\System32\\lsass.exe", "0x1410", "unsigned"), nullptr},
        {"sc stop PawSensor", Proc("C:\\Windows\\System32\\sc.exe", "sc stop PawSensor", "C:\\Windows\\System32\\cmd.exe"), "PAW-R-0127"},
        {"sc stop PawSensor from uninstaller (unless)", Proc("C:\\Windows\\System32\\sc.exe", "sc stop PawSensor", "C:\\Program Files\\Pawprint\\Uninstall.exe"), nullptr},
        {"net stop vss", Proc("C:\\Windows\\System32\\net.exe", "net stop vss", "C:\\x.exe"), "PAW-R-0122"},
        {"net stop spooler (benign)", Proc("C:\\Windows\\System32\\net.exe", "net stop spooler", "C:\\Windows\\System32\\cmd.exe"), nullptr},
        {"powershell -enc", Proc("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell -EncodedCommand SQBFAFgA", "C:\\Windows\\explorer.exe"), "PAW-R-0010"},
        {"powershell -enc RemoteSigned (unless)", Proc("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell -ExecutionPolicy RemoteSigned -enc AAAA", "C:\\Windows\\explorer.exe"), nullptr},
        {"winword -> cmd", Proc("C:\\Windows\\System32\\cmd.exe", "cmd /c calc", "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"), "PAW-R-0001"},
        {"Run key by temp exe", Reg("C:\\Temp\\a.exe", "set_value", "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Updater"), "PAW-R-0020"},
        {"Run key by explorer (unless)", Reg("C:\\Windows\\explorer.exe", "set_value", "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "OneDrive"), nullptr},
        {"IFEO Debugger", Reg("C:\\Temp\\a.exe", "set_value", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe", "Debugger"), "PAW-R-0026"},
        {"fsutil usn deletejournal", Proc("C:\\Windows\\System32\\fsutil.exe", "fsutil usn deletejournal /D C:", "C:\\x.exe"), "PAW-R-0126"},
        {"thread_create (no rules)", [] { Event e; e.common.event_type = "thread_create"; e.common.image_path = "C:\\x.exe"; return e; }(), nullptr},
    };

    int failed = 0;
    for (const Case& c : cases) {
        auto hits = RuleMatcher::Evaluate(bundle, c.ev);
        // collect 룰은 탐지가 아니므로 기대 비교에서 제외한다(서비스와 같은 규칙).
        std::vector<const LocalRule*> dets;
        for (const LocalRule* r : hits) {
            if (r && r->local.mode != LocalMode::Collect) dets.push_back(r);
        }
        bool ok = c.expectRule ? Hit(dets, c.expectRule) : dets.empty();
        std::string got;
        for (const LocalRule* r : dets) { if (!got.empty()) got += ","; got += r->id; }
        std::printf("%s %-42s expect=%-11s got=[%s]\n", ok ? "PASS" : "FAIL", c.name,
                    c.expectRule ? c.expectRule : "(none)", got.c_str());
        if (!ok) failed++;
    }

    // ── 수집 등급 판정 테스트(suppress·collect 승격·등급표·fallback) ───────
    struct TierCase {
        const char* name;
        Event ev;
        Tier expect;
    };
    const std::vector<TierCase> tierCases = {
        {"탐지 매칭 → alert", Proc("C:\\Windows\\System32\\vssadmin.exe", "vssadmin delete shadows /all /quiet", "C:\\Users\\a\\evil.exe"), Tier::Alert},
        {"process_create 평상 → core", Proc("C:\\Windows\\System32\\notepad.exe", "notepad", "C:\\Windows\\explorer.exe"), Tier::Core},
        {"서명 system32 모듈 → 억제 drop", Module("C:\\Windows\\System32\\kernel32.dll", "valid"), Tier::Drop},
        {"pid 4 이벤트 → 억제 drop", [] { Event e = FileEv("write", "C:\\pagefile.sys"); e.common.pid = 4; return e; }(), Tier::Drop},
        {"미서명 temp 모듈 → 승격 core", Module("C:\\Users\\a\\AppData\\Local\\Temp\\x.dll", "unsigned"), Tier::Core},
        {"서명 program files 모듈 → context", Module("C:\\Program Files\\7-Zip\\7z.dll", "valid"), Tier::Context},
        {"드라이버 로드 → 승격 core", Module("C:\\Windows\\Temp\\pw.sys", "valid"), Tier::Core},
        {"원격 스레드 → 승격 core", [] { Event e; e.common.event_type = "thread_create"; e.common.pid = 1234; e.common.image_path = "C:\\x.exe"; return e; }(), Tier::Core},
        {"실행 파일 생성 → 승격 core", FileEv("create", "C:\\Users\\a\\Downloads\\x.exe"), Tier::Core},
        {"실행 파일 쓰기 → context", FileEv("write", "C:\\Users\\a\\Downloads\\x.exe"), Tier::Context},
        {"등급표 밖 타입 → fallback drop", [] { Event e; e.common.event_type = "clipboard_capture"; e.common.pid = 1234; return e; }(), Tier::Drop},
        // T2 의존 서버 룰 승격 이관(PAW-C-0005~0009) 케이스
        {"시작 폴더 쓰기 → 승격 core", FileEv("write", "C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk"), Tier::Core},
        {"접근성 바이너리 교체 → 승격 core", FileEv("write", "C:\\Windows\\System32\\sethc.exe"), Tier::Core},
        {"관리 공유 쓰기 → 승격 core", FileEv("write", "\\\\FILESRV01\\ADMIN$\\payload.exe"), Tier::Core},
        {"랜섬 확장자 rename → 승격 core", FileEv("rename", "C:\\Users\\a\\Documents\\report.docx.locked"), Tier::Core},
        {"비시스템 드라이브 쓰기 → 승격 core", FileEv("write", "E:\\staging\\dump.dll"), Tier::Core},
        {"비시스템 드라이브 robocopy (unless) → context", [] { Event e = FileEv("write", "E:\\backup\\tool.dll"); e.common.image_path = "C:\\Windows\\System32\\Robocopy.exe"; return e; }(), Tier::Context},
        // 11-09 실측 튜닝(번들 2026.11.09-1): SUP-0001 경로 기반 전환 + SUP-0003
        {"서명정보 없는 system32 모듈 → 억제 drop", Module("C:\\Windows\\System32\\DXCore.dll", ""), Tier::Drop},
        {"UUS(윈도우 업데이트) 모듈 → 억제 drop", Module("C:\\Windows\\UUS\\amd64\\UusBrain.dll", ""), Tier::Drop},
        {"system32 드라이버 로드 (unless) → 승격 core", Module("C:\\Windows\\System32\\drivers\\pw.sys", ""), Tier::Core},
        {"EdgeUpdate 디렉터리 쓰기 → 억제 drop", [] { Event e = FileEv("write", "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Download\\{56EB18A0}\\MicrosoftEdge_X64.exe"); e.common.image_path = "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe"; return e; }(), Tier::Drop},
    };

    TierClassifier classifier;
    classifier.SetBlock(std::make_shared<CollectionBlock>(bundle.collection));
    for (const TierCase& tc : tierCases) {
        auto hits = RuleMatcher::Evaluate(bundle, tc.ev);
        const Tier got = classifier.Classify(tc.ev, Summarize(hits));
        const bool ok = (got == tc.expect);
        std::printf("%s [tier] %-34s expect=%-7s got=%s\n", ok ? "PASS" : "FAIL", tc.name,
                    TierName(tc.expect), TierName(got));
        if (!ok) failed++;
    }

    std::printf("%zu cases, %d failed\n", cases.size() + tierCases.size(), failed);
    return failed == 0 ? 0 : 2;
}
