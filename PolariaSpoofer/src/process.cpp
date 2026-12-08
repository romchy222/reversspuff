#include "spoofer.h"

#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <algorithm>
#include <cstring>

namespace polaria {

RemoteProcess::~RemoteProcess() { Close(); }

void RemoteProcess::Close() {
    if (h_) { CloseHandle(h_); h_ = nullptr; }
    pid_ = 0;
}

bool RemoteProcess::OpenByName(const std::string& name) {
    Close();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    std::wstring wname(name.begin(), name.end());
    bool found = false;
    uint32_t foundPid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, wname.c_str()) == 0) {
                found = true;
                foundPid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (!found) return false;
    return OpenByPid(foundPid);
}

bool RemoteProcess::OpenByPid(uint32_t pid) {
    Close();
    h_ = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                     PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h_) {
        LogErr("OpenProcess(%u) failed err=%lu", pid, GetLastError());
        return false;
    }
    pid_ = pid;
    return true;
}

bool RemoteProcess::ReadRaw(uint64_t addr, void* buf, size_t len, size_t& got) const {
    got = 0;
    if (!h_ || !buf || !len) return false;
    SIZE_T n = 0;
    if (!ReadProcessMemory(h_, reinterpret_cast<LPCVOID>(addr), buf, len, &n)) return false;
    got = static_cast<size_t>(n);
    return got == len;
}

bool RemoteProcess::WriteRaw(uint64_t addr, const void* buf, size_t len, size_t& wrote) const {
    wrote = 0;
    if (!h_ || !buf || !len) return false;
    SIZE_T n = 0;
    if (!WriteProcessMemory(h_, reinterpret_cast<LPVOID>(addr), buf, len, &n)) return false;
    wrote = static_cast<size_t>(n);
    return wrote == len;
}

bool RemoteProcess::ModuleBase(const std::string& name, uint64_t& base, uint64_t& size) const {
    base = 0; size = 0;
    if (!h_) return false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    std::wstring wname(name.begin(), name.end());
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, wname.c_str()) == 0) {
                base = reinterpret_cast<uint64_t>(me.modBaseAddr);
                size = me.modBaseSize;
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

bool RemoteProcess::ModulePath(const std::string& name, std::wstring& path) const {
    path.clear();
    if (!h_) return false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    std::wstring wname(name.begin(), name.end());
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, wname.c_str()) == 0) {
                path = me.szExePath;
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

// ---- DLL injection ----------------------------------------------------------

bool RemoteProcess::InjectDll(const std::wstring& dllPath) const {
    if (!h_) return false;
    SIZE_T pathBytes = (dllPath.size() + 1) * sizeof(wchar_t);
    void* remotePath = VirtualAllocEx(h_, nullptr, pathBytes,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePath) {
        LogErr("inject: VirtualAllocEx failed err=%lu", GetLastError());
        return false;
    }
    SIZE_T written = 0;
    if (!WriteProcessMemory(h_, remotePath, dllPath.c_str(), pathBytes, &written) ||
        written != pathBytes) {
        LogErr("inject: WriteProcessMemory failed err=%lu", GetLastError());
        VirtualFreeEx(h_, remotePath, 0, MEM_RELEASE);
        return false;
    }
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC loadLib = GetProcAddress(k32, "LoadLibraryW");
    if (!loadLib) {
        LogErr("inject: GetProcAddress(LoadLibraryW) failed");
        VirtualFreeEx(h_, remotePath, 0, MEM_RELEASE);
        return false;
    }
    HANDLE th = CreateRemoteThread(h_, nullptr, 0,
                                   reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLib),
                                   remotePath, 0, nullptr);
    if (!th) {
        LogErr("inject: CreateRemoteThread failed err=%lu", GetLastError());
        VirtualFreeEx(h_, remotePath, 0, MEM_RELEASE);
        return false;
    }
    WaitForSingleObject(th, 30000);
    DWORD exitCode = 0;
    GetExitCodeThread(th, &exitCode);
    CloseHandle(th);
    VirtualFreeEx(h_, remotePath, 0, MEM_RELEASE);
    if (exitCode == 0) {
        LogErr("inject: LoadLibraryW in target returned NULL");
        return false;
    }
    Log("inject: DLL loaded, remote hmod=0x%lX", exitCode);
    return true;
}

bool RemoteProcess::EjectDll() const {
    if (!h_) return false;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC freeLib = GetProcAddress(k32, "FreeLibrary");
    if (!freeLib) return false;
    uint64_t base = 0, size = 0;
    if (!ModuleBase("PolariaHook.dll", base, size)) {
        LogWarn("eject: PolariaHook.dll not found in target");
        return false;
    }
    HANDLE th = CreateRemoteThread(h_, nullptr, 0,
                                   reinterpret_cast<LPTHREAD_START_ROUTINE>(freeLib),
                                   reinterpret_cast<void*>(base), 0, nullptr);
    if (!th) {
        LogErr("eject: CreateRemoteThread failed err=%lu", GetLastError());
        return false;
    }
    WaitForSingleObject(th, 30000);
    CloseHandle(th);
    Log("eject: PolariaHook.dll unloaded from target");
    return true;
}

// ---- build validation ------------------------------------------------------
// Verifies that the target process matches the build the config was made for.
//
// Saturn stage2 is mapped manually (VirtualAlloc + run DllMain / entry) and is
// NOT registered as a module, so CreateToolhelp32Snapshot cannot see it. We
// locate it structurally:
//   1) Search modules again first (in case the loader used LoadLibrary).
//   2) Scan private committed regions for a PE header whose OptionalHeader
//      SizeOfImage == target_image_size (0x2B71000 for the SaturnFree build).
// If we find such a region, validate gffa_render_text_rva by reading the
// prologue 4C 89 4C and only then declare OK.
//
// The values come from SaturnFree loader-direct.log / Hooks.cs; the code
// reads them from the live process, never trusts them blindly.

bool FindManualPe(const RemoteProcess& proc, uint64_t expectedImageSize,
                  uint64_t& peBase, uint64_t& peImageSize) {
    peBase = 0;
    peImageSize = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0x10000;
    const uint64_t kMaxAddr = 0x00007FFFFFFEFFFFULL;

    while (addr < kMaxAddr) {
        SIZE_T q = VirtualQueryEx(proc.Handle(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
        if (q == 0) break;
        uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        uint64_t regionSize = mbi.RegionSize;
        uint64_t next = base + regionSize;
        if (next <= addr) break;

        bool committed = (mbi.State == MEM_COMMIT);
        bool privateMem = (mbi.Type == MEM_PRIVATE);
        bool readable = (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE |
                                        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                        PAGE_EXECUTE_WRITECOPY)) != 0;
        if (!committed || !privateMem || !readable || (mbi.Protect & PAGE_GUARD) ||
            regionSize < 0x100) {
            addr = next;
            continue;
        }

        // A manually mapped PE usually starts at the region start.
        uint8_t mz[2]{};
        size_t got = 0;
        if (!(proc.ReadRaw(base, mz, 2, got) && got == 2 && mz[0] == 'M' && mz[1] == 'Z')) {
            addr = next;
            continue;
        }
        DWORD e_lfanew = 0;
        if (!(proc.ReadRaw(base + 0x3C, &e_lfanew, sizeof(e_lfanew), got) &&
              got == sizeof(e_lfanew) && e_lfanew < 0x1000)) {
            addr = next;
            continue;
        }
        uint8_t sig[4]{};
        if (!(proc.ReadRaw(base + e_lfanew, sig, 4, got) && got == 4 &&
              sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0)) {
            addr = next;
            continue;
        }
        uint8_t opt[96]{};
        if (!(proc.ReadRaw(base + e_lfanew + 24, opt, sizeof(opt), got) && got == sizeof(opt))) {
            addr = next;
            continue;
        }
        uint16_t magic = static_cast<uint16_t>(opt[0] | (opt[1] << 8));
        if (magic != 0x20B) { // only PE32+ (map layout differs for PE32)
            addr = next;
            continue;
        }
        uint32_t sz = 0;
        memcpy(&sz, opt + 0x38, 4); // SizeOfImage
        if (sz < 0x1000) {
            addr = next;
            continue;
        }
        if (expectedImageSize == 0 || sz == expectedImageSize) {
            peBase = base;
            peImageSize = sz;
            return true;
        }
        addr = next;
    }
    return false;
}

bool ValidateTarget(const Config& cfg, const RemoteProcess& proc) {
    bool ok = true;

    if (cfg.targetImageSize) {
        // 1) registered module with the expected base name / image size
        uint64_t base = 0, size = 0;
        if (proc.ModuleBase("stage2.dll", base, size) ||
            proc.ModuleBase("stage2.bin", base, size) ||
            proc.ModuleBase("gffa.exe", base, size) ||
            proc.ModuleBase("gffa.dll", base, size)) {
            Log("validate: stage2 module @0x%llX size=0x%llX (expect 0x%llX)",
                base, size, cfg.targetImageSize);
            if (size != cfg.targetImageSize) {
                LogErr("validate: stage2 SizeOfImage mismatch — different build!");
                ok = false;
            }
        } else {
            // 2) manual mapping — scan private regions for a PE with matching SizeOfImage
            Log("validate: stage2 not a module, scanning for manual-mapped PE with SizeOfImage=0x%llX",
                cfg.targetImageSize);
            uint64_t peBase = 0, peSize = 0;
            if (FindManualPe(proc, cfg.targetImageSize, peBase, peSize)) {
                Log("validate: manual PE @0x%llX SizeOfImage=0x%llX — matches",
                    peBase, peSize);
                base = peBase;
                size = peSize;
            } else {
                LogWarn("validate: stage2 not found by SizeOfImage — cannot confirm build identity");
                return false;   // treat as validation failure (build mismatch/unmapped)
            }
        }

        // 3) optional gffa rendertext prologue check
        if (cfg.gffaRenderTextRva) {
            uint64_t fnAddr = base + cfg.gffaRenderTextRva;
            uint8_t prologue[4]{};
            size_t got = 0;
            if (proc.ReadRaw(fnAddr, prologue, 4, got) && got == 4) {
                Log("validate: RenderText prologue @0x%llX = %02X %02X %02X %02X",
                    fnAddr, prologue[0], prologue[1], prologue[2], prologue[3]);
                // Saturn expects 4C 89 4C (Hooks.cs InstallRenderTextHook)
                if (prologue[0] != 0x4C || prologue[1] != 0x89 || prologue[2] != 0x4C) {
                    LogErr("validate: RenderText prologue mismatch — different build!");
                    ok = false;
                }
            } else {
                LogWarn("validate: cannot read RenderText prologue at 0x%llX", fnAddr);
            }
        }
    }

    if (ok) Log("validate: build identity OK");
    return ok;
}

} // namespace polaria