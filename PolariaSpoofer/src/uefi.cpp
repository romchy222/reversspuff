#include "spoofer.h"

#include <windows.h>
#include <string>
#include <vector>
#include <cstring>

// UEFI NVRAM spoofer.
//
// Two distinct mechanisms exist for UEFI variable spoofing:
//
//   (a) Write a variable actually into NVRAM (SetFirmwareEnvironmentVariableExW).
//       Its value becomes visible to the *whole system* (all processes, BIOS
//       after reboot, Windows on next boot). This is what SpoofUefi does.
//       It is NOT virtual: it changes the variable permanently (until next
//       real write). Use it only for variables where a persistent fake is
//       acceptable/needed (e.g. "show the BIOS some other serial var").
//
//   (b) Intercept GetFirmwareEnvironmentVariableW/Wx calls *inside the target*.
//       Only possible with an injected DLL. PolariaHook.dll does that.
//
// SetFirmwareEnvironmentVariableExW REQUIREMENTS (the previous version was
// broken on this point):
//   * Attributes MUST be non-zero. Passing 0 returns ERROR_INVALID_PARAMETER.
//     The native value is VARIABLE_ATTRIBUTE_NON_VOLATILE (0x1) plus, for
//     vendor/runtime vars, BOOTSERVICE_ACCESS (0x2) | RUNTIME_ACCESS (0x4)
//     = 0x7 for "survive reboot, readable from Win32/runtime".
//   * Caller needs SeSystemEnvironmentPrivilege (admin).
//   * The variable name and GUID form the identity; the value is raw bytes.
//
// On legacy (non-UEFI) BIOS this function returns ERROR_INVALID_FUNCTION or
// ERROR_NOT_SUPPORTED — we report that and do not pretend success.

namespace polaria {

namespace {

// EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS.
// The SDKs used with some VS installations omit the named constants, so use
// the UEFI-spec values explicitly.
constexpr DWORD kVarAttrs = 0x00000001u | 0x00000002u | 0x00000004u;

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
    SetLastError(ERROR_SUCCESS);
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    DWORD err = GetLastError();
    CloseHandle(tok);
    return ok && err == ERROR_SUCCESS;
}

// EFI variable namespace GUIDs: these are the ones commonly read by target
// binaries for "machine identity" — EFI_GLOBAL_VARIABLE and EFI ImageSecurity.
// The config allows a per-variable guid override via "name@guid=hexbytes".
constexpr const wchar_t* kEfiGlobalVariableGuid =
    L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}";

} // namespace

bool SpoofUefi(const Config& cfg) {
    if (!cfg.uefi) { Log("uefi spoof disabled"); return true; }

    if (cfg.uefiVars.empty()) {
        LogWarn("uefi: no uefi.vars in config — nothing to write; "
                "add e.g. uefi.vars=MyVar=0102FF (name=hexbytes, ; separated)");
        return false;
    }

    if (!EnablePrivilege(SE_SYSTEM_ENVIRONMENT_NAME)) {
        LogWarn("uefi: SeSystemEnvironmentPrivilege not available (need Administrator)");
        return false;
    }

    int ok = 0;
    for (const auto& [rawName, data] : cfg.uefiVars) {
        // allow "Name@GUID" — split at '@'
        std::string namePart = rawName;
        std::wstring guidPart = kEfiGlobalVariableGuid;
        size_t at = rawName.find('@');
        if (at != std::string::npos && at + 1 < rawName.size()) {
            namePart = rawName.substr(0, at);
            std::string g = rawName.substr(at + 1);
            guidPart.assign(g.begin(), g.end());
        }
        std::wstring wname(namePart.begin(), namePart.end());

        if (cfg.dryRun) {
            Log("uefi: [dry-run] would set '%s' guid=%ls (%zu bytes, attrs=0x%X)",
                namePart.c_str(), guidPart.c_str(), data.size(), kVarAttrs);
            ok++;
            continue;
        }

        SetLastError(ERROR_SUCCESS);
        BOOL r = SetFirmwareEnvironmentVariableExW(
            wname.c_str(), guidPart.c_str(),
            data.empty() ? nullptr : const_cast<uint8_t*>(data.data()),
            static_cast<DWORD>(data.size()),
            kVarAttrs);
        DWORD err = GetLastError();
        if (r) {
            Log("uefi: set '%s' guid=%ls (%zu bytes)", namePart.c_str(), guidPart.c_str(),
                data.size());
            ok++;
        } else if (err == ERROR_INVALID_FUNCTION || err == ERROR_NOT_SUPPORTED) {
            LogWarn("uefi: SetFirmwareEnvironmentVariableEx not supported on this firmware "
                    "(legacy BIOS or unsupported variable '%s')", namePart.c_str());
        } else {
            LogWarn("uefi: set '%s' failed err=%lu", namePart.c_str(), err);
        }
    }
    Log("uefi: wrote %d/%zu var(s)", ok, cfg.uefiVars.size());
    return ok > 0;
}

} // namespace polaria
