#include "spoofer.h"
#include "hookdll.h"

#include <windows.h>
#include <cstdio>
#include <string>

// Writes the HookConfig into %TEMP%\polariahook.cfg, which PolariaHook.dll reads
// on DLL_PROCESS_ATTACH (fallback when POLARIA_HOOK_CONFIG is not set).

namespace polaria {

bool WriteHookConfig(const Config& cfg) {
    HookConfig hc{};
    hc.magic = 0x5346484F;
    hc.version = 1;
    hc.spoofVolumes = (cfg.volumeSerial != 0);
    hc.spoofTpm = cfg.tpmHook;
    hc.volumeSerial[0] = static_cast<uint8_t>(cfg.volumeSerial & 0xFF);
    hc.volumeSerial[1] = static_cast<uint8_t>((cfg.volumeSerial >> 8) & 0xFF);
    hc.volumeSerial[2] = static_cast<uint8_t>((cfg.volumeSerial >> 16) & 0xFF);
    hc.volumeSerial[3] = static_cast<uint8_t>((cfg.volumeSerial >> 24) & 0xFF);

    char tmp[MAX_PATH]{};
    DWORD tn = GetTempPathA(MAX_PATH, tmp);
    if (tn == 0 || tn >= MAX_PATH) {
        LogErr("hookcfg: GetTempPath failed err=%lu", GetLastError());
        return false;
    }
    char path[MAX_PATH]{};
    snprintf(path, sizeof(path), "%spolariahook.cfg", tmp);
    snprintf(hc.logPath, sizeof(hc.logPath), "%spolariahook.log", tmp);

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        LogErr("hookcfg: create %s failed err=%lu", path, GetLastError());
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(h, &hc, sizeof(hc), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != sizeof(hc)) {
        LogErr("hookcfg: write failed err=%lu", GetLastError());
        return false;
    }
    Log("hookcfg: wrote %s (volumes=%d tpm=%d serial=0x%08X)",
        path, hc.spoofVolumes, hc.spoofTpm, cfg.volumeSerial);
    return true;
}

} // namespace polaria