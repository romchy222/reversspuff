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
struct HookConfig {
    uint32_t magic;             // 0x5346484F "SFHO"
    uint32_t version;           // 1
    bool     spoofVolumes;
    bool     spoofTpm;
    uint8_t  volumeSerial[4];   // fake 32-bit volume serial
    char     logPath[MAX_PATH];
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