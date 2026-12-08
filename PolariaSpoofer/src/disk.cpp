#include "spoofer.h"

#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <array>
#include <cstring>

// Disk IDENTIFY spoofer.
//
// The target (sarurn.exe) reads disk identity in two ways:
//   * IOCTL_ATA_PASS_THROUGH_DIRECT with ATA_IDENTIFY_DEVICE (0xEC) — official
//     ATA passthrough, requires admin but is standard since Vista. The model
//     is at IDENTIFY words 27..46 and the serial at words 10..19.
//   * A vendor IOCTL 0x4D004 (observed in loader-direct.log). That IOCTL is
//     NOT the official ATA passthrough code (0x4D02C/0x4D030) and on the
//     current probe run it returned identify=0 for both disks — it is a
//     vendor-defined control the disk driver does not implement.
//
// A disk IDENTIFY response comes from firmware. You cannot *write* the model
// or serial back to the drive with a standard IOCTL — ATA IDENTIFY is
// read-only. That means an "external write" spoofer of the drive's own
// identity does not exist. The only way to make the target see a different
// model/serial is to intercept its DeviceIoControl in the target process and
// rewrite the response in-flight — that is done by PolariaHook.dll.
//
// So this module:
//   external mode: reads IDENTIFY through IOCTL_ATA_PASS_THROUGH_DIRECT and
//                  logs the model/serial (probe-grade), and in dry-run prints
//                  the values that WOULD be patched by the DLL.
//   internal mode: the actual replacement happens in hookdll.cpp on the
//                  DeviceIoControl IAT slot.
//
// The disk.config "disks.list" still carries the target model/serial the user
// wants; it is copied into the HookConfig that is pushed into the target.

namespace polaria {

namespace {

// ATA passthrough structures and codes (defined in <ntddscsi.h> / <winioctl.h>
// when _WIN32_WINNT >= 0x0600). We define them explicitly to avoid SDK version
// issues. All layouts match the official Microsoft definitions.
struct AtaPassThroughEx {
    USHORT Length;
    USHORT AtaFlags;
    UCHAR  PathId;
    UCHAR  TargetId;
    UCHAR  Lun;
    UCHAR  ReservedAsUchar;
    ULONG  DataTransferLength;
    ULONG  TimeOutValue;
    ULONG  ReservedAsUlong;
    ULONG_PTR DataBufferOffset;   // DIRECT: pointer; BUFFERED: offset from start
    UCHAR  PreviousTaskFile[8];
    UCHAR  CurrentTaskFile[8];
};

constexpr USHORT kAtaFlagsDrdyRequired = 0x0001;
constexpr USHORT kAtaFlagsDataIn       = 0x0002;
constexpr USHORT kAtaFlagsDataOut      = 0x0004;

constexpr DWORD IOCTL_ATA_PASS_THROUGH_DIRECT_CODE = 0x0004D030;
constexpr DWORD IOCTL_ATA_PASS_THROUGH_CODE        = 0x0004D02C;
constexpr DWORD VENDOR_IDENTIFY_IOCTL_0x4D004      = 0x0004D004;
constexpr DWORD VENDOR_VOLUME_IOCTL_0x4D0000       = 0x004D0000;

constexpr ULONG kAtaIdentifyTimeout = 10;       // seconds
constexpr ULONG kAtaIdentifyData = 512;

// When DataBufferOffset is 0 or not set, fall back to the Buffered layout.
inline bool AtaBufferOffsetIsPointer(DWORD offset) {
    return offset != 0;
}

bool IdentifyDisk(const std::string& dev, uint8_t out[512], DWORD& codeUsed, DWORD& errOut) {
    std::string path = dev;
    if (path.rfind("\\\\.\\", 0) != 0) path = "\\\\.\\" + path;
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        errOut = GetLastError();
        return false;
    }

    // ---- DIRECT variant: DataBufferOffset is a pointer to data
    struct AtaPassThroughDirect {
        AtaPassThroughEx hdr;
        USHORT reserved;
        uint8_t data[512];
    };
    AtaPassThroughDirect direct{};
    direct.hdr.Length = sizeof(AtaPassThroughEx);
    direct.hdr.AtaFlags = kAtaFlagsDrdyRequired | kAtaFlagsDataIn;
    direct.hdr.DataTransferLength = kAtaIdentifyData;
    direct.hdr.TimeOutValue = kAtaIdentifyTimeout;
    direct.hdr.DataBufferOffset = reinterpret_cast<ULONG_PTR>(direct.data);   // DIRECT: pointer to our data
    direct.reserved = 0;
    direct.hdr.CurrentTaskFile[6] = 0xEC; // ATA_IDENTIFY_DEVICE

    DWORD br = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_ATA_PASS_THROUGH_DIRECT_CODE,
                              &direct, sizeof(direct), &direct, sizeof(direct), &br, nullptr);
    if (ok && br >= offsetof(AtaPassThroughDirect, data) + kAtaIdentifyData) {
        memcpy(out, direct.data, 512);
        codeUsed = IOCTL_ATA_PASS_THROUGH_DIRECT_CODE;
        CloseHandle(h);
        return true;
    }
    DWORD directErr = GetLastError();
    CloseHandle(h);

    // ---- Buffered variant: EX + 2 reserved + data
    HANDLE h2 = CreateFileA(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, 0, nullptr);
    if (h2 == INVALID_HANDLE_VALUE) {
        errOut = directErr;
        return false;
    }
    struct AtaPassThroughBuffered {
        AtaPassThroughEx hdr;
        USHORT reserved;
        uint8_t data[512];
    };
    AtaPassThroughBuffered buffered{};
    buffered.hdr.Length = sizeof(AtaPassThroughEx);
    buffered.hdr.AtaFlags = kAtaFlagsDrdyRequired | kAtaFlagsDataIn;
    buffered.hdr.DataTransferLength = kAtaIdentifyData;
    buffered.hdr.TimeOutValue = kAtaIdentifyTimeout;
    buffered.hdr.DataBufferOffset = offsetof(AtaPassThroughBuffered, data);   // BUFFERED: offset from start
    buffered.reserved = 0;
    buffered.hdr.CurrentTaskFile[6] = 0xEC;
    DWORD br2 = 0;
    BOOL ok2 = DeviceIoControl(h2, IOCTL_ATA_PASS_THROUGH_CODE,
                               &buffered, sizeof(buffered), &buffered, sizeof(buffered), &br2, nullptr);
    CloseHandle(h2);
    if (!ok2 || br2 < offsetof(AtaPassThroughBuffered, data) + kAtaIdentifyData) {
        errOut = ok ? ERROR_BUFFER_OVERFLOW : directErr;
        return false;
    }
    memcpy(out, buffered.data, 512);
    codeUsed = IOCTL_ATA_PASS_THROUGH_CODE;
    return true;
}

// Swap byte pairs (ATA IDENTIFY strings are word-per-ASCII-char, little-endian).
std::string AtaString(const uint8_t* id, int word, int words) {
    std::string s;
    s.reserve(words * 2);
    for (int w = 0; w < words; w++) {
        int off = (word + w) * 2;
        s.push_back(static_cast<char>(id[off + 1]));
        s.push_back(static_cast<char>(id[off]));
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
    while (!s.empty() && (s.front() == ' ' || s.front() == '\0')) s.erase(s.begin());
    return s;
}

} // namespace

bool SpoofDisks(const Config& cfg) {
    if (!cfg.disks) { Log("disk spoof disabled"); return true; }

    if (cfg.diskList.empty()) {
        LogWarn("disks: no disc list in config — run --probe first or set disks.list");
        return false;
    }

    // External mode: read-only IDENTIFY (report what we can see). The actual
    // replacement is done by PolariaHook.dll on the target's DeviceIoControl.
    if (!cfg.hookDll) {
        LogWarn("disks: external write to disk identity is not possible — ATA IDENTIFY "
                "is read-only. Enable hook_dll=1 (internal mode) to intercept "
                "DeviceIoControl in the target.");
    }

    int readable = 0;
    for (const auto& d : cfg.diskList) {
        uint8_t id[512]{};
        DWORD code = 0, err = 0;
        if (!IdentifyDisk(d.device, id, code, err)) {
            LogWarn("disks: IDENTIFY %s failed err=%lu (need admin; not an ATA drive, or vendor IOCTL)",
                    d.device.c_str(), err);
            continue;
        }
        readable++;
        std::string model = AtaString(id, 27, 20);
        std::string serial = AtaString(id, 10, 10);
        Log("disks: %s IDENTIFY via 0x%X model='%s' serial='%s'",
            d.device.c_str(), code, model.c_str(), serial.c_str());
        if (!d.model.empty() || !d.serial.empty()) {
            Log("disks: target for DLL hook -> model='%s' serial='%s'",
                d.model.c_str(), d.serial.c_str());
        }
    }
    if (readable == 0) {
        LogWarn("disks: no readable IDENTIFY — nothing to patch");
        return false;
    }
    // External write path is not available; report as handled if hook will
    // run, otherwise as a warning.
    if (!cfg.hookDll) {
        LogWarn("disks: %d disk(s) readable but no internal hook configured — no change made",
                readable);
        return false;
    }
    Log("disks: %d disk(s) readable, replacement scheduled via PolariaHook.dll (DeviceIoControl)",
        readable);
    return true;
}

bool SpoofVolumes(const Config& cfg) {
    if (!cfg.volumes) { Log("volume spoof disabled"); return true; }
    if (!cfg.hookDll) {
        LogWarn("volumes: volume serial (IOCTL 0x4D0000) requires internal hook — "
                "enable hook_dll=1 + volume_serial");
        return false;
    }
    Log("volumes: 0x4D0000 replacement scheduled via PolariaHook.dll");
    return true;
}

} // namespace polaria