#include "hookdll.h"

#include <windows.h>
#include <winioctl.h>
#include <tlhelp32.h>
#include <cstddef>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <string>
#include <vector>

// ATA passthrough definitions (not in standard SDK)
#ifndef IOCTL_SCSI_BASE
#define IOCTL_SCSI_BASE FILE_DEVICE_CONTROLLER
#endif
#define IOCTL_ATA_PASS_THROUGH          CTL_CODE(IOCTL_SCSI_BASE, 0x040b, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_ATA_PASS_THROUGH_DIRECT   CTL_CODE(IOCTL_SCSI_BASE, 0x040c, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define ATA_FLAGS_DATA_IN               0x02

typedef struct _ATA_PASS_THROUGH_EX {
    USHORT Length;
    USHORT AtaFlags;
    UCHAR  PathId;
    UCHAR  TargetId;
    UCHAR  Lun;
    UCHAR  ReservedAsUchar;
    ULONG  DataTransferLength;
    ULONG  TimeOutValue;
    ULONG  ReservedAsUlong;
    ULONG_PTR DataBufferOffset;
    UCHAR  PreviousTaskFile[8];
    UCHAR  CurrentTaskFile[8];
} ATA_PASS_THROUGH_EX, *PATA_PASS_THROUGH_EX;

// PolariaHook.dll — injected into the target process.
//
// What it does on DLL_PROCESS_ATTACH:
//   1. Resolve config (PATH from POLARIA_HOOK_CONFIG, else %TEMP%\polariahook.cfg).
//   2. Locate the module(s) whose IAT we must patch:
//      a) the stage2 image, which SaturnFree maps manually with VirtualAlloc
//         and is therefore NOT a registered module. We find it by scanning
//         private committed regions for a PE image whose OptionalHeader
//         SizeOfImage matches the configured value (or, if that is 0, the
//         first plausible manual PE we cross).
//      b) as a fallback, the process main module (GetModuleHandleW(nullptr)),
//         in case the target links DeviceIoControl statically.
//   3. Patch IAT entries in that module's .idata — DeviceIoControl (volume
//      serial + disk IDENTIFY) and tbs.dll!* (TPM log only).
//
// Patching the IAT of the *host image* (not this DLL) is what makes the hook
// effective: a call to DeviceIoControl from code inside the host image goes
// through the host IAT slot. Patching this DLL's IAT would only affect the
// DLL's own imports, which is useless here.
//
// This is a deliberate limitation: an IAT patch only redirects statically
// imported calls. Calls resolved at runtime via GetProcAddress("DeviceIoControl")
// bypass it. SaturnFree's stage2 imports DeviceIoControl through its IAT, so
// IAT patching catches it.

namespace polaria {

// forward decl (definition further down, outside the anonymous namespace)
void WriteIdentifyString(uint8_t* id, int firstWord, int words, const char* src);

namespace {

HMODULE g_self = nullptr;
HookConfig g_cfg{};
std::string g_logPath;

using DeviceIoControl_t = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
DeviceIoControl_t orig_DeviceIoControl = nullptr;

using Tbsip_Submit_Command_t = LONG(WINAPI*)(void*, void*, UINT32, void*, UINT32*);
using Tbsi_Get_OwnerAuth_t = LONG(WINAPI*)(void*, UINT32, UINT8*, UINT32*);
using Tbsi_Context_Create_t = LONG(WINAPI*)(void*, void*);
using Tbsi_GetDeviceInfo_t = LONG(WINAPI*)(void*, UINT32, void*, UINT32*);
Tbsip_Submit_Command_t orig_Tbsip_Submit_Command = nullptr;
Tbsi_Get_OwnerAuth_t orig_Tbsi_Get_OwnerAuth = nullptr;
Tbsi_Context_Create_t orig_Tbsi_Context_Create = nullptr;
Tbsi_GetDeviceInfo_t orig_Tbsi_GetDeviceInfo = nullptr;

struct IatEntry { void** slot; void* original; };
std::vector<IatEntry> g_hooks;

// Read the imported-function name at [imageBase + hintRva + 2] safely.
// We only accept RVA values in a plausible range; a malformed IAT would
// otherwise crash the target.
bool SafeStringAt(uint8_t* imageBase, size_t imageSize, DWORD rva, std::string& out) {
    if (rva < 2 || rva >= imageSize - 1) return false;
    const char* s = reinterpret_cast<const char*>(imageBase + rva + 2); // +2 to skip hint
    size_t limit = imageSize - rva - 2;
    size_t n = strnlen(s, limit);
    if (n == 0 || n >= limit) return false;
    out.assign(s, n);
    return true;
}

// Patch one IAT slot for a given (dllName, funcName) in the image at
// [imageBase, imageBase+imageSize). All RVAs are validated against imageSize.
bool PatchIat(uint8_t* imageBase, size_t imageSize,
              const char* dllName, const char* funcName,
              void* hook, void** outSlot, void** outOrig) {
    if (imageSize < 0x100) return false;
    IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(imageBase);
    if (imageSize < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > imageSize) return false;
    IMAGE_NT_HEADERS64* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(imageBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD impSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (impRva == 0 || impSize == 0) return false;
    if ((size_t)impRva + impSize > imageSize) return false;
    if (impSize % sizeof(IMAGE_IMPORT_DESCRIPTOR) != 0 && impSize < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return false;

    IMAGE_IMPORT_DESCRIPTOR* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(imageBase + impRva);
    for (size_t n = 0; n < impSize / sizeof(IMAGE_IMPORT_DESCRIPTOR) + 1; n++) {
        if (desc->Name == 0 && desc->FirstThunk == 0 && desc->OriginalFirstThunk == 0) break;
        if (desc->Name >= imageSize) break;
        const char* mod = reinterpret_cast<const char*>(imageBase + desc->Name);
        if (_stricmp(mod, dllName) != 0) { desc++; continue; }

        DWORD thunkRva = (desc->OriginalFirstThunk != 0) ? desc->OriginalFirstThunk : desc->FirstThunk;
        DWORD ftRva = desc->FirstThunk;
        if (thunkRva == 0 || ftRva == 0) { desc++; continue; }
        if (thunkRva >= imageSize || ftRva >= imageSize) { desc++; continue; }

        for (size_t i = 0;; i++) {
            DWORD64 thunkOff = (DWORD64)i * sizeof(IMAGE_THUNK_DATA64);
            if (thunkRva + thunkOff + sizeof(DWORD64) > imageSize) break;
            if (ftRva + thunkOff + sizeof(void*) > imageSize) break;
            DWORD64 t = *reinterpret_cast<DWORD64*>(imageBase + thunkRva + thunkOff);
            if (t == 0) break;
            if (t & IMAGE_ORDINAL_FLAG64) continue;  // import by ordinal, not by name
            DWORD hintRva = (DWORD)(t & 0x7FFFFFFF);
            std::string fn;
            if (!SafeStringAt(imageBase, imageSize, hintRva, fn)) continue;
            if (fn != funcName) continue;

            void** slot = reinterpret_cast<void**>(imageBase + ftRva + thunkOff);
            DWORD oldProt = 0;
            if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt)) return false;
            void* original = *slot;
            *slot = hook;
            DWORD dummy = 0;
            VirtualProtect(slot, sizeof(void*), oldProt, &dummy);
            g_hooks.push_back({slot, original});
            *outSlot = slot;
            *outOrig = original;
            return true;
        }
        desc++;
    }
    return false;
}

// Find the manually-mapped stage2 image: a PE in private committed memory
// whose SizeOfImage is expectedSize. If expectedSize is 0, the first PE image
// in private memory is returned (best effort).
bool FindManualPe(HMODULE& outBase, size_t& outSize) {
    outBase = nullptr;
    outSize = 0;
    uint64_t expectedSize = g_cfg.targetImageSize ? g_cfg.targetImageSize : 0;
    uint8_t* own = reinterpret_cast<uint8_t*>(g_self);
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0x10000;
    const uint64_t kMaxAddr = 0x00007FFFFFFEFFFFULL;

    while (addr < kMaxAddr) {
        SIZE_T q = VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
        if (q == 0) break;
        uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        uint64_t regionSize = mbi.RegionSize;
        uint64_t next = base + regionSize;
        if (next <= addr) break;

        bool usable = (mbi.State == MEM_COMMIT) && (mbi.Type == MEM_PRIVATE) &&
                      (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                                      PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
                      !(mbi.Protect & PAGE_GUARD);
        if (usable && reinterpret_cast<uint8_t*>(base) != own) {
            uint8_t* p = reinterpret_cast<uint8_t*>(base);
            __try {
                if (p[0] == 'M' && p[1] == 'Z') {
                    IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(p);
                    if ((uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) < regionSize) {
                        IMAGE_NT_HEADERS64* nt =
                            reinterpret_cast<IMAGE_NT_HEADERS64*>(p + dos->e_lfanew);
                        if (nt->Signature == IMAGE_NT_SIGNATURE &&
                            nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                            uint32_t sz = nt->OptionalHeader.SizeOfImage;
                            if ((expectedSize == 0 || sz == expectedSize) && sz >= 0x1000) {
                                outBase = reinterpret_cast<HMODULE>(p);
                                outSize = sz;
                                return true;
                            }
                        }
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                // unreadable region — skip
            }
        }
        addr = next;
    }
    return false;
}

// DeviceIoControl hook: runs after the real call, then rewrites fields in the
// caller's OUT buffer in place.
BOOL WINAPI HookDeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode,
                                LPVOID lpInBuffer, DWORD nInBufferSize,
                                LPVOID lpOutBuffer, DWORD nOutBufferSize,
                                LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped) {
    BOOL r = orig_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
                                  lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);
    if (!r) return r;

    // ---- volume serial: vendor IOCTL 0x4D0000 writes serial at +4
    if (dwIoControlCode == 0x4D0000 && g_cfg.spoofVolumes &&
        lpOutBuffer && nOutBufferSize >= 8 && lpBytesReturned && *lpBytesReturned >= 8) {
        uint8_t* out = static_cast<uint8_t*>(lpOutBuffer);
        memcpy(out + 4, g_cfg.volumeSerial, 4);
        HookLog("[HOOK] DeviceIoControl 0x4D0000 volume serial -> %02X%02X%02X%02X",
                g_cfg.volumeSerial[0], g_cfg.volumeSerial[1],
                g_cfg.volumeSerial[2], g_cfg.volumeSerial[3]);
        return r;
    }

    // ---- disk IDENTIFY via standard ATA passthrough
    if (g_cfg.spoofDisks &&
        (dwIoControlCode == IOCTL_ATA_PASS_THROUGH_DIRECT ||
         dwIoControlCode == IOCTL_ATA_PASS_THROUGH) &&
        lpOutBuffer && nOutBufferSize >= sizeof(ATA_PASS_THROUGH_EX) &&
        lpBytesReturned && *lpBytesReturned >= sizeof(ATA_PASS_THROUGH_EX)) {
        auto* hdr = reinterpret_cast<ATA_PASS_THROUGH_EX*>(lpOutBuffer);
        if ((hdr->AtaFlags & ATA_FLAGS_DATA_IN) &&
            hdr->CurrentTaskFile[6] == 0xEC &&
            hdr->DataTransferLength >= 512) {
            // DIRECT: DataBufferOffset is a pointer to the caller's data buffer.
            // Buffered: DataBufferOffset is an offset inside lpOutBuffer.
            uint8_t* data = nullptr;
            if (dwIoControlCode == IOCTL_ATA_PASS_THROUGH_DIRECT) {
                if (hdr->DataBufferOffset)
                    data = reinterpret_cast<uint8_t*>(hdr->DataBufferOffset);
            } else {
                if (hdr->DataBufferOffset >= sizeof(ATA_PASS_THROUGH_EX) &&
                    hdr->DataBufferOffset + 512 <= nOutBufferSize)
                    data = static_cast<uint8_t*>(lpOutBuffer) + hdr->DataBufferOffset;
            }
            if (data) {
                if (g_cfg.diskModel[0]) WriteIdentifyString(data, 27, 20, g_cfg.diskModel);
                if (g_cfg.diskSerial[0]) WriteIdentifyString(data, 10, 10, g_cfg.diskSerial);
                HookLog("[HOOK] DeviceIoControl 0x%X IDENTIFY patched: model='%s' serial='%s'",
                        dwIoControlCode, g_cfg.diskModel, g_cfg.diskSerial);
            }
        }
    }

    return r;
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

// Write an ASCII string into an ATA IDENTIFY buffer at a word offset.
// ATA IDENTIFY stores each word little-endian with the FIRST character in the
// HIGH byte: for characters c[2k] c[2k+1], memory holds
//   id[off + 0] = c[2k+1]  (low byte)
//   id[off + 1] = c[2k]    (high byte)
// Read code (disk.cpp AtaString) reads id[off+1] first, then id[off], so this
// layout round-trips correctly.
void WriteIdentifyString(uint8_t* id, int firstWord, int words, const char* src) {
    int maxChars = words * 2;
    size_t n = strlen(src);
    for (int i = 0; i < maxChars; i++) {
        char c = (i < (int)n) ? src[i] : ' ';
        int wordIdx = i / 2;
        int byteInWord = i % 2;                 // 0 = first char (high byte)
        int memOff = firstWord * 2 + wordIdx * 2 + (1 - byteInWord);
        id[memOff] = static_cast<uint8_t>(c);
    }
}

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
    HANDLE h = CreateFileA(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written;
        SetFilePointer(h, 0, nullptr, FILE_END);
        WriteFile(h, line, static_cast<DWORD>(strlen(line)), &written, nullptr);
        CloseHandle(h);
    }
    OutputDebugStringA(line);
}

// ---- install / remove -------------------------------------------------------

bool InstallHooks(const HookConfig& cfg) {
    g_cfg = cfg;
    if (cfg.logPath[0]) {
        g_logPath = cfg.logPath;
    } else {
        char tmp[MAX_PATH]{};
        if (GetTempPathA(MAX_PATH, tmp) > 0) g_logPath = std::string(tmp) + "polariahook.log";
    }
    HookLog("[HOOK] InstallHooks volumes=%d tpm=%d disks=%d targetSize=0x%llX",
            cfg.spoofVolumes, cfg.spoofTpm, cfg.spoofDisks,
            (unsigned long long)cfg.targetImageSize);

    // Find the image whose IAT we patch.
    HMODULE hostModule = nullptr;
    size_t hostSize = 0;
    if (FindManualPe(hostModule, hostSize)) {
        HookLog("[HOOK] host image = manual PE @%p size=0x%zX", hostModule, hostSize);
    } else {
        hostModule = GetModuleHandleW(nullptr);
        if (hostModule) {
            IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hostModule);
            IMAGE_NT_HEADERS64* nt =
                reinterpret_cast<IMAGE_NT_HEADERS64*>(reinterpret_cast<uint8_t*>(hostModule) + dos->e_lfanew);
            hostSize = nt->OptionalHeader.SizeOfImage;
        }
        HookLog("[HOOK] manual PE not found, using main module @%p size=0x%zX",
                hostModule, hostSize);
    }

    if (hostModule && hostSize) {
        uint8_t* base = reinterpret_cast<uint8_t*>(hostModule);

        if (cfg.spoofVolumes || cfg.spoofDisks) {
            void* slot = nullptr, *orig = nullptr;
            if (PatchIat(base, hostSize, "KERNEL32.dll", "DeviceIoControl",
                         reinterpret_cast<void*>(&HookDeviceIoControl), &slot, &orig)) {
                orig_DeviceIoControl = reinterpret_cast<DeviceIoControl_t>(orig);
                HookLog("[HOOK] DeviceIoControl IAT patched in host @%p", slot);
            } else {
                HookLog("[HOOK] WARN: DeviceIoControl IAT not found in host");
            }
        }

        if (cfg.spoofTpm) {
            struct { const char* dll; const char* fn; void* hook; void** orig; } targets[] = {
                { "tbs.dll", "Tbsip_Submit_Command", reinterpret_cast<void*>(&HookTbsip_Submit_Command),
                  reinterpret_cast<void**>(&orig_Tbsip_Submit_Command) },
                { "tbs.dll", "Tbsi_Get_OwnerAuth", reinterpret_cast<void*>(&HookTbsi_Get_OwnerAuth),
                  reinterpret_cast<void**>(&orig_Tbsi_Get_OwnerAuth) },
                { "tbs.dll", "Tbsi_Context_Create", reinterpret_cast<void*>(&HookTbsi_Context_Create),
                  reinterpret_cast<void**>(&orig_Tbsi_Context_Create) },
                { "tbs.dll", "Tbsi_GetDeviceInfo", reinterpret_cast<void*>(&HookTbsi_GetDeviceInfo),
                  reinterpret_cast<void**>(&orig_Tbsi_GetDeviceInfo) },
            };
            for (auto& t : targets) {
                void* slot = nullptr;
                if (PatchIat(base, hostSize, t.dll, t.fn, t.hook, &slot, t.orig)) {
                    HookLog("[HOOK] %s!%s IAT patched", t.dll, t.fn);
                } else {
                    HookLog("[HOOK] WARN: %s!%s IAT not found", t.dll, t.fn);
                }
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
        DWORD dummy;
        VirtualProtect(h.slot, sizeof(void*), oldProt, &dummy);
    }
    g_hooks.clear();
    HookLog("[HOOK] RemoveHooks done (all slots restored)");
}

} // namespace polaria

// ---- DllMain ----------------------------------------------------------------

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        polaria::g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        char path[MAX_PATH]{};
        DWORD n = GetEnvironmentVariableA("POLARIA_HOOK_CONFIG", path, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) {
            char tmp[MAX_PATH]{};
            DWORD tn = GetTempPathA(MAX_PATH, tmp);
            if (tn > 0 && tn < MAX_PATH) {
                strcpy_s(path, MAX_PATH, tmp);
                strcat_s(path, MAX_PATH, "polariahook.cfg");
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
                if (read == sizeof(cfg) && cfg.magic == 0x5346484F &&
                    cfg.structSize == sizeof(polaria::HookConfig)) {
                    polaria::InstallHooks(cfg);
                } else {
                    polaria::HookLog("[HOOK] config read=%lu magic=0x%08X structSize=%u "
                                     "(expect %zu) — bad; rebuild both from same header",
                                     read, cfg.magic, cfg.structSize,
                                     sizeof(polaria::HookConfig));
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
