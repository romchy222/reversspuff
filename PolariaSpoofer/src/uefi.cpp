#include "spoofer.h"

#include <windows.h>
#include <string>
#include <vector>

// UEFI variable spoofer: writes fake values to NVRAM variables.
// Observed in loader-direct.log:
//   [FW] GetFirmwareEnv 'BootCurrent' guid='{8be4df61-93ca-11d2-aa0d-00e098032b8c}'
//   [FW] GetFirmwareEnv 'Boot0000'  guid='{8be4df61-93ca-11d2-aa0d-00e098032b8c}'
//
// Requires SeSystemEnvironmentPrivilege (enabled via AdjustTokenPrivileges).

namespace polaria {

namespace {

bool EnablePrivilege(const wchar_t* name) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    TOKEN_PRIVILEGES tp{};
    if (!LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid)) {
        CloseHandle(tok); return false;
    }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(tok);
    return ok && GetLastError() != ERROR_NOT_ALL_ASSIGNED;
}

} // namespace

bool SpoofUefi(const Config& cfg) {
    if (!cfg.uefi) { Log("uefi spoof disabled"); return true; }
    if (cfg.dryRun) { Log("uefi: dry-run"); return true; }

    if (!EnablePrivilege(SE_SYSTEM_ENVIRONMENT_NAME)) {
        LogWarn("uefi: SeSystemEnvironmentPrivilege not available (need admin)");
        return false;
    }

    // EFI_GLOBAL_VARIABLE GUID
    GUID g = {0x8be4df61, 0x93ca, 0x11d2, {0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}};

    int ok = 0;
    for (const auto& [name, data] : cfg.uefiVars) {
        std::wstring wname(name.begin(), name.end());
        DWORD attrs = 0;
        BOOL r = SetFirmwareEnvironmentVariableExW(
            wname.c_str(), reinterpret_cast<LPCWSTR>(&g),
            const_cast<uint8_t*>(data.data()), static_cast<DWORD>(data.size()),
            attrs);
        if (r) {
            Log("uefi: set '%s' (%zu bytes)", name.c_str(), data.size());
            ok++;
        } else {
            LogWarn("uefi: SetFirmwareEnvironmentVariable('%s') failed err=%lu",
                    name.c_str(), GetLastError());
        }
    }
    Log("uefi: set %d/%zu vars", ok, cfg.uefiVars.size());
    return ok > 0;
}

} // namespace polaria