#include "spoofer.h"
#include "hookdll.h"

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>

// Writes the HookConfig into %TEMP%\polariahook.cfg, which PolariaHook.dll reads
// on DLL_PROCESS_ATTACH (fallback when POLARIA_HOOK_CONFIG is not set).

namespace polaria {

namespace {

void CopyTruncated(char* dst, size_t dstSize, const std::string& src) {
    size_t n = src.size() < dstSize - 1 ? src.size() : dstSize - 1;
    memcpy(dst, src.data(), n);
    dst[n] = 0;
}

} // namespace

bool WriteHookConfig(const Config& cfg) {
    HookConfig hc{};
    hc.magic = 0x5346484F;
    hc.version = 2;
    hc.structSize = sizeof(HookConfig);
    hc.spoofVolumes = (cfg.volumeSerial != 0);
    hc.spoofTpm = cfg.tpmHook;
    hc.targetImageSize = cfg.targetImageSize;
    hc.volumeSerial[0] = static_cast<uint8_t>(cfg.volumeSerial & 0xFF);
    hc.volumeSerial[1] = static_cast<uint8_t>((cfg.volumeSerial >> 8) & 0xFF);
    hc.volumeSerial[2] = static_cast<uint8_t>((cfg.volumeSerial >> 16) & 0xFF);
    hc.volumeSerial[3] = static_cast<uint8_t>((cfg.volumeSerial >> 24) & 0xFF);

    // take the first disk from disks.list as the replacement (most targets
    // only enumerate PhysicalDrive0); if multiple entries, the DLL sees one.
    if (!cfg.diskList.empty()) {
        hc.spoofDisks = true;
        CopyTruncated(hc.diskModel, sizeof(hc.diskModel), cfg.diskList.front().model);
        CopyTruncated(hc.diskSerial, sizeof(hc.diskSerial), cfg.diskList.front().serial);
    } else {
        hc.spoofDisks = false;
    }

    char tmp[MAX_PATH]{};
    DWORD tn = GetTempPathA(MAX_PATH, tmp);
    if (tn == 0 || tn >= MAX_PATH) {
        LogErr("hookcfg: GetTempPath failed err=%lu", GetLastError());
        return false;
    }
    char path[MAX_PATH]{};
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%spolariahook.cfg", tmp);
    _snprintf_s(hc.logPath, sizeof(hc.logPath), _TRUNCATE, "%spolariahook.log", tmp);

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
    Log("hookcfg: wrote %s (volumes=%d tpm=%d disks=%d serial=0x%08X size=%u)",
        path, hc.spoofVolumes, hc.spoofTpm, hc.spoofDisks, cfg.volumeSerial,
        static_cast<unsigned>(sizeof(hc)));
    return true;
}

} // namespace polaria
