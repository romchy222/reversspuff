#pragma once
// PolariaSpoofer internal hook DLL
// IAT-patches the target process to intercept:
//   - DeviceIoControl (volume serial IOCTL 0x4D0000)
//   - tbs.dll Tbsip_*/Tbsi_* (TPM reads)
// Injected via CreateRemoteThread + LoadLibrary, or loaded by the external
// tool after it has already opened the process.

#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace polaria {

// config passed from external tool via shared memory or file
//
// Version 2 adds disk IDENTIFY spoofing fields. The size of this struct is
// part of the handshake: the external spoofer and PolariaHook.dll must be
// built from the same header. If the run reports "config size mismatch",
// rebuild both from this project.
struct HookConfig {
    uint32_t magic;             // 0x5346484F "SFHO"
    uint32_t version;           // 2
    bool     spoofVolumes;
    bool     spoofTpm;
    bool     spoofDisks;        // intercept ATA IDENTIFY passthrough
    uint8_t  volumeSerial[4];   // fake 32-bit volume serial
    uint64_t targetImageSize;   // SizeOfImage of the manual-mapped stage2 (0 = first PE found)
    char     diskModel[41];     // fake disk model (ATA IDENTIFY words 27..46, 40 chars)
    char     diskSerial[21];    // fake disk serial (ATA IDENTIFY words 10..19, 20 chars)
    char     logPath[MAX_PATH];
    // size tag for handshake — see above
    uint32_t structSize;
};

// called from DllMain on PROCESS_ATTACH
bool InstallHooks(const HookConfig& cfg);
void RemoveHooks();

// logging (writes to cfg.logPath)
void HookLog(const char* fmt, ...);

} // namespace polaria

// ---- injection (external side) ---------------------------------------------
// Injection is implemented in process.cpp as RemoteProcess::InjectDll/EjectDll
// (CreateRemoteThread + LoadLibraryW), and WriteHookConfig in hookinject.cpp.