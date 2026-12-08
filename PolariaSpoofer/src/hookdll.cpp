#include "hookdll.h"

#include <winioctl.h>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <vector>

// IAT hook DLL: intercepts DeviceIoControl and tbs.dll calls in the target.
// Uses classic IAT patching (same technique as SaturnFree Hooks.cs Patch()).

namespace polaria {

namespace {

HMODULE g_self = nullptr;
HookConfig g_cfg{};
std::string g_logPath;

using DeviceIoControl_t = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
DeviceIoControl_t orig_DeviceIoControl = nullptr;
void** iatSlot_DeviceIoControl = nullptr;

using Tbsip_Submit_Command_t = LONG(WINAPI*)(void*, void*, UINT32, void*, UINT32*);
using Tbsi_Get_OwnerAuth_t = LONG(WINAPI*)(void*, UINT32, UINT8*, UINT32*);
using Tbsi_Context_Create_t = LONG(WINAPI*)(void*, void*);
using Tbsi_GetDeviceInfo_t = LONG(WINAPI*)(void*, UINT32, void*, UINT32*);
Tbsip_Submit_Command_t orig_Tbsip_Submit_Command = nullptr;
Tbsi_Get_OwnerAuth_t orig_Tbsi_Get_OwnerAuth = nullptr;
Tbsi_Context_Create_t orig_Tbsi_Context_Create = nullptr;
Tbsi_GetDeviceInfo_t orig_Tbsi_GetDeviceInfo = nullptr;

void** iatSlot_Tbsip_Submit_Command = nullptr;
void** iatSlot_Tbsi_Get_OwnerAuth = nullptr;
void** iatSlot_Tbsi_Context_Create = nullptr;
void** iatSlot_Tbsi_GetDeviceInfo = nullptr;

struct IatEntry { void** slot; void* original; };
std::vector<IatEntry> g_hooks;

bool PatchIat(const char* dllName, const char* funcName, void* hook, void** outSlot, void** outOrig) {
    HMODULE self = g_self;
    if (!self) return false;
    uint8_t* base = reinterpret_cast<uint8_t*>(self);
    DWORD e_lfanew = *reinterpret_cast<DWORD*>(base + 0x3C);
    uint8_t* nt = base + e_lfanew;
    WORD magic = *reinterpret_cast<WORD*>(nt + 24);
    DWORD ddOff = (magic == 0x20B) ? 112 : 96;
    DWORD impRva = *reinterpret_cast<DWORD*>(nt + 24 + ddOff + 8);
    if (impRva == 0) return false;

    uint8_t* desc = base + impRva;
    for (int guard = 0; guard < 256; guard++) {
        DWORD oft = *reinterpret_cast<DWORD*>(desc);
        DWORD nameRva = *reinterpret_cast<DWORD*>(desc + 12);
        DWORD ft = *reinterpret_cast<DWORD*>(desc + 16);
        if (oft == 0 && nameRva == 0 && ft == 0) break;
        const char* mod = reinterpret_cast<const char*>(base + nameRva);
        if (_stricmp(mod, dllName) == 0) {
            DWORD thunkRva = (oft != 0) ? oft : ft;
            uint8_t* thunk = base + thunkRva;
            for (int i = 0; i < 4096; i++) {
                UINT64 t = *reinterpret_cast<UINT64*>(thunk + i * 8);
                if (t == 0) break;
                if ((t & 0x8000000000000000ULL) == 0) {
                    uint8_t* hint = base + (DWORD)(t & 0x7FFFFFFF);
                    const char* fn = reinterpret_cast<const char*>(hint + 2);
                    if (strcmp(fn, funcName) == 0) {
                        void** slot = reinterpret_cast<void**>(base + ft + i * 8);
                        *outSlot = slot;
                        *outOrig = *slot;
                        DWORD oldProt;
                        VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt);
                        *slot = hook;
                        VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
                        g_hooks.push_back({slot, *outOrig});
                        return true;
                    }
                }
            }
        }
        desc += 20;
    }
    return false;
}

} // namespace

// ---- logging ---------------------------------------------------------------

void HookLog(const char* fmt, ...) {
    if (g_logPath.empty()) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[1200];
    snprintf(line, sizeof(line), "[%02u:%02u:%02u.%03u] %s\n",
             st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
    HANDLE h = CreateFileA(g_logPath.c_str(), FILE_APPEND_DATA,
                           FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written;
        SetFilePointer(h, 0, nullptr, FILE_END);
        WriteFile(h, line, static_cast<DWORD>(strlen(line)), &written, nullptr);
        CloseHandle(h);
    }
    OutputDebugStringA(line);
}

// ---- hook implementations -------------------------------------------------

namespace {

BOOL WINAPI HookDeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode,
                                LPVOID lpInBuffer, DWORD nInBufferSize,
                                LPVOID lpOutBuffer, DWORD nOutBufferSize,
                                LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped) {
    if (dwIoControlCode == 0x4D0000 && g_cfg.spoofVolumes && lpOutBuffer && nOutBufferSize >= 8) {
        BOOL r = orig_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
                                      lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);
        if (r && lpBytesReturned && *lpBytesReturned >= 8) {
            uint8_t* out = static_cast<uint8_t*>(lpOutBuffer);
            memcpy(out + 4, g_cfg.volumeSerial, 4);
            HookLog("[HOOK] DeviceIoControl 0x4D0000 volume serial -> %02X%02X%02X%02X",
                    g_cfg.volumeSerial[0], g_cfg.volumeSerial[1],
                    g_cfg.volumeSerial[2], g_cfg.volumeSerial[3]);
        }
        return r;
    }
    return orig_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
                                lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);
}

LONG WINAPI HookTbsip_Submit_Command(void* hContext, void* pCommand, UINT32 cbCommand,
                                     void* pResult, UINT32* pcbResult) {
    HookLog("[HOOK] Tbsip_Submit_Command cbCommand=%u", cbCommand);
    return orig_Tbsip_Submit_Command(hContext, pCommand, cbCommand, pResult, pcbResult);
}

LONG WINAPI HookTbsi_Get_OwnerAuth(void* hContext, UINT32 ownerAuthType,
                                   UINT8* pOwnerAuth, UINT32* pcbOwnerAuth) {
    HookLog("[HOOK] Tbsi_Get_OwnerAuth type=%u", ownerAuthType);
    return orig_Tbsi_Get_OwnerAuth(hContext, ownerAuthType, pOwnerAuth, pcbOwnerAuth);
}

LONG WINAPI HookTbsi_Context_Create(void* pContext, void* pVersion) {
    HookLog("[HOOK] Tbsi_Context_Create");
    return orig_Tbsi_Context_Create(pContext, pVersion);
}

LONG WINAPI HookTbsi_GetDeviceInfo(void* hContext, UINT32 infoType,
                                   void* pbResult, UINT32* pcbResult) {
    HookLog("[HOOK] Tbsi_GetDeviceInfo type=%u", infoType);
    return orig_Tbsi_GetDeviceInfo(hContext, infoType, pbResult, pcbResult);
}

} // namespace

// ---- install / remove -------------------------------------------------------

bool InstallHooks(const HookConfig& cfg) {
    g_cfg = cfg;
    g_logPath = cfg.logPath;
    HookLog("[HOOK] InstallHooks volumes=%d tpm=%d", cfg.spoofVolumes, cfg.spoofTpm);

    if (cfg.spoofVolumes) {
        if (PatchIat("KERNEL32.dll", "DeviceIoControl",
                     reinterpret_cast<void*>(&HookDeviceIoControl),
                     reinterpret_cast<void**>(&iatSlot_DeviceIoControl),
                     reinterpret_cast<void**>(&orig_DeviceIoControl))) {
            HookLog("[HOOK] DeviceIoControl IAT patched");
        } else {
            HookLog("[HOOK] WARN: DeviceIoControl IAT not found");
        }
    }

    if (cfg.spoofTpm) {
        struct { const char* dll; const char* fn; void* hook; void** slot; void** orig; } targets[] = {
            { "tbs.dll", "Tbsip_Submit_Command", reinterpret_cast<void*>(&HookTbsip_Submit_Command),
              reinterpret_cast<void**>(&iatSlot_Tbsip_Submit_Command), reinterpret_cast<void**>(&orig_Tbsip_Submit_Command) },
            { "tbs.dll", "Tbsi_Get_OwnerAuth", reinterpret_cast<void*>(&HookTbsi_Get_OwnerAuth),
              reinterpret_cast<void**>(&iatSlot_Tbsi_Get_OwnerAuth), reinterpret_cast<void**>(&orig_Tbsi_Get_OwnerAuth) },
            { "tbs.dll", "Tbsi_Context_Create", reinterpret_cast<void*>(&HookTbsi_Context_Create),
              reinterpret_cast<void**>(&iatSlot_Tbsi_Context_Create), reinterpret_cast<void**>(&orig_Tbsi_Context_Create) },
            { "tbs.dll", "Tbsi_GetDeviceInfo", reinterpret_cast<void*>(&HookTbsi_GetDeviceInfo),
              reinterpret_cast<void**>(&iatSlot_Tbsi_GetDeviceInfo), reinterpret_cast<void**>(&orig_Tbsi_GetDeviceInfo) },
        };
        for (auto& t : targets) {
            if (PatchIat(t.dll, t.fn, t.hook, t.slot, t.orig)) {
                HookLog("[HOOK] %s!%s IAT patched", t.dll, t.fn);
            } else {
                HookLog("[HOOK] WARN: %s!%s IAT not found", t.dll, t.fn);
            }
        }
    }

    HookLog("[HOOK] InstallHooks done, %zu hooks active", g_hooks.size());
    return !g_hooks.empty();
}

void RemoveHooks() {
    for (auto& h : g_hooks) {
        DWORD oldProt;
        VirtualProtect(h.slot, sizeof(void*), PAGE_READWRITE, &oldProt);
        *h.slot = h.original;
        VirtualProtect(h.slot, sizeof(void*), oldProt, &oldProt);
    }
    g_hooks.clear();
    HookLog("[HOOK] RemoveHooks done");
}

} // namespace polaria

// ---- DllMain ----------------------------------------------------------------

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        polaria::g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        // config resolution order:
        //   1. POLARIA_HOOK_CONFIG env var (if set before process start)
        //   2. %TEMP%\polariahook.cfg  (written by the injecting tool)
        char path[MAX_PATH]{};
        DWORD n = GetEnvironmentVariableA("POLARIA_HOOK_CONFIG", path, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) {
            char tmp[MAX_PATH]{};
            DWORD tn = GetTempPathA(MAX_PATH, tmp);
            if (tn > 0 && tn < MAX_PATH) {
                snprintf(path, sizeof(path), "%spolariahook.cfg", tmp);
            }
        }
        if (path[0]) {
            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                polaria::HookConfig cfg{};
                DWORD read = 0;
                ReadFile(h, &cfg, sizeof(cfg), &read, nullptr);
                CloseHandle(h);
                if (read == sizeof(cfg) && cfg.magic == 0x5346484F) {
                    polaria::InstallHooks(cfg);
                } else {
                    polaria::HookLog("[HOOK] config read=%lu magic=0x%08X (bad)",
                                    read, cfg.magic);
                }
            } else {
                polaria::HookLog("[HOOK] config %s not found err=%lu", path, GetLastError());
            }
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        polaria::RemoveHooks();
    }
    return TRUE;
}