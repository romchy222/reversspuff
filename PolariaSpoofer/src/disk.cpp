#include "spoofer.h"

#include <windows.h>
#include <winioctl.h>
#include <string>
#include <vector>
#include <array>

// Disk spoofer: patches IDENTIFY_DEVICE data (serial/model) in the target
// process by intercepting IOCTL_STORAGE_QUERY_PROPERTY / IOCTL_ATA_PASS_THROUGH.
//
// Observed in loader-direct.log:
//   [IOCTL] dev='\\.\PhysicalDrive0' code=0x4D004  (IDENTIFY passthrough)
//   [IOCTL] dev='\\.\C:' code=0x4D0000             (volume serial)

namespace polaria {

namespace {

// ATA IDENTIFY word fields (byte-swapped 16-bit words)
// words 10..19 = serial (20 chars), words 27..46 = model (40 chars)
constexpr int kIdentifySerialWord = 10;
constexpr int kIdentifyModelWord = 27;

// IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400 (observed in Saturn log)
constexpr DWORD IOCTL_STORAGE_QUERY_PROPERTY_EX = 0x2D1400;

void SwapIdentifyString(uint8_t* p, int bytes) {
    for (int i = 0; i + 1 < bytes; i += 2) std::swap(p[i], p[i + 1]);
}

bool PatchIdentifyBuffer(uint8_t* buf, size_t len,
                         const std::string& model, const std::string& serial) {
    if (len < 512) return false;
    uint8_t serialBuf[20];
    memset(serialBuf, ' ', 20);
    memcpy(serialBuf, serial.c_str(), serial.size() < 20 ? serial.size() : 20);
    SwapIdentifyString(serialBuf, 20);
    memcpy(buf + kIdentifySerialWord * 2, serialBuf, 20);
    uint8_t modelBuf[40];
    memset(modelBuf, ' ', 40);
    memcpy(modelBuf, model.c_str(), model.size() < 40 ? model.size() : 40);
    SwapIdentifyString(modelBuf, 40);
    memcpy(buf + kIdentifyModelWord * 2, modelBuf, 40);
    return true;
}

} // namespace

bool SpoofDisks(const Config& cfg) {
    if (!cfg.disks) { Log("disk spoof disabled"); return true; }

    if (cfg.diskList.empty()) {
        LogWarn("disks: no diskList in config — run --probe first");
        return false;
    }

    int ok = 0;
    int found = 0;
    for (const auto& d : cfg.diskList) {
        std::string dev = d.device;
        if (dev.rfind("\\\\.\\", 0) != 0) dev = "\\\\.\\" + dev;
        HANDLE h = CreateFileA(dev.c_str(), cfg.dryRun ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE),
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            LogWarn("disks: open %s failed err=%lu", dev.c_str(), GetLastError());
            continue;
        }
        uint8_t id[512];
        memset(id, 0, sizeof(id));
        DWORD br = 0;
        BOOL r = DeviceIoControl(h, 0x4D004, nullptr, 0, id, sizeof(id), &br, nullptr);
        if (!r || br < 512) {
            LogWarn("disks: IDENTIFY via 0x4D004 failed for %s err=%lu got=%lu",
                    dev.c_str(), GetLastError(), br);
            CloseHandle(h);
            continue;
        }
        found++;
        // log what was actually read (byte-swapped ATA strings)
        char curModel[41]{}, curSerial[21]{};
        for (int w = 0; w < 20; w++) {
            curModel[w * 2] = (char)id[(27 + w) * 2 + 1];
            curModel[w * 2 + 1] = (char)id[(27 + w) * 2];
        }
        for (int w = 0; w < 10; w++) {
            curSerial[w * 2] = (char)id[(10 + w) * 2 + 1];
            curSerial[w * 2 + 1] = (char)id[(10 + w) * 2];
        }
        auto trim = [](char* s, size_t n) {
            std::string t(s, n);
            while (!t.empty() && (t.back() == ' ' || t.back() == '\0')) t.pop_back();
            return t;
        };
        Log("disks: %s CURRENT model='%s' serial='%s'",
            dev.c_str(), trim(curModel, 40).c_str(), trim(curSerial, 20).c_str());

        if (cfg.dryRun) {
            Log("disks: [dry-run] would write model='%s' serial='%s'",
                d.model.c_str(), d.serial.c_str());
            CloseHandle(h);
            continue;
        }

        if (PatchIdentifyBuffer(id, sizeof(id), d.model, d.serial)) {
            DWORD bw = 0;
            if (DeviceIoControl(h, 0x4D004, id, sizeof(id), id, sizeof(id), &bw, nullptr)) {
                Log("disks: patched %s model='%s' serial='%s'",
                    dev.c_str(), d.model.c_str(), d.serial.c_str());
                ok++;
            } else {
                LogWarn("disks: write %s failed err=%lu", dev.c_str(), GetLastError());
            }
        }
        CloseHandle(h);
    }

    if (cfg.dryRun) {
        Log("disks: [dry-run] IDENTIFY readable on %d/%zu device(s)",
            found, cfg.diskList.size());
        return found > 0;
    }
    Log("disks: patched %d/%zu (readable %d)", ok, cfg.diskList.size(), found);
    return ok > 0;
}

bool SpoofVolumes(const Config& cfg) {
    if (!cfg.volumes) { Log("volume spoof disabled"); return true; }
    if (cfg.dryRun) { Log("volumes: dry-run"); return true; }
    LogWarn("volumes: IOCTL 0x4D0000 spoof requires internal hook — not implemented in external mode");
    return false;
}

} // namespace polaria