#include "spoofer.h"

#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <cstring>
#include <algorithm>

// SMBIOS spoofer: patches type 0 (BIOS), type 1 (System), type 2 (Baseboard),
// type 4 (Processor) strings in the remote process's SMBIOS raw table.
//
// Sources observed in SaturnFree loader-direct.log:
//   [FW] EnumSystemFirmwareTables sig=0x41435049 ('IPCA')   -> ACPI tables
//   [FW] GetSystemFirmwareTable sig='IPCA' id=0x...          -> ACPI (SSDT/DMAR/...)
//   [SMB] type=4 socket='LGA1151' cpuMfr='Intel(R) Corporation'
//   [SMB] type=1 ... serial='To Be Filled By O.E.M.'
//
// Saturn stage2 also reads SMBIOS via 'RSMB' provider (GetSystemFirmwareTable
// sig='RSMB' id=0). We patch the raw SMBIOS table in the target's memory.

namespace polaria {

namespace {

#pragma pack(push, 1)
struct SmBiosHeader { uint8_t type, length; uint16_t handle; };
#pragma pack(pop)

// scan a byte range of the remote process for the SMBIOS anchor and validate
bool ScanRangeForSmbios(const RemoteProcess& proc, uint64_t base, uint64_t size,
                        uint64_t& tableAddr, uint32_t& tableLen) {
    const uint8_t anchor[4] = { '_', 'S', 'M', '_' };
    std::vector<uint8_t> chunk(0x10000);
    for (uint64_t off = 0; off < size; off += chunk.size()) {
        size_t want = static_cast<size_t>(std::min<uint64_t>(chunk.size(), size - off));
        size_t got = 0;
        if (!proc.ReadRaw(base + off, chunk.data(), want, got)) {
            // partial page / unreadable — skip this chunk, keep going
            if (got < 4) continue;
        }
        if (got < 4) continue;
        for (size_t i = 0; i + 4 <= got; i++) {
            if (memcmp(chunk.data() + i, anchor, 4) != 0) continue;
            uint64_t cand = base + off + i;
            SmBiosHeader h{};
            if (!proc.Read(cand, h) || h.length < 4 || h.length > 0x200) continue;
            // walk the table: each structure = header + formatted area + string set
            uint64_t p = cand;
            uint32_t total = 0;
            bool sawType1 = false;
            for (int guard = 0; guard < 4096; guard++) {
                SmBiosHeader th{};
                if (!proc.Read(p, th) || th.length < 4 || th.length > 0x400) break;
                if (th.type == 1) sawType1 = true;
                p += th.length;
                uint8_t b = 0, b2 = 0;
                int strBytes = 0;
                bool terminated = false;
                while (strBytes < 0x2000) {
                    if (!proc.Read(p, b)) break;
                    if (b == 0) {
                        if (proc.Read(p + 1, b2) && b2 == 0) { p += 2; terminated = true; break; }
                    }
                    p++; strBytes++;
                }
                if (!terminated) { total = 0; break; }
                total = static_cast<uint32_t>(p - cand);
                if (th.type == 127) break;
            }
            // a real SMBIOS table contains a type 1 (system) entry and is not tiny
            if (sawType1 && total > 0x40 && total < 0x100000) {
                tableAddr = cand;
                tableLen = total;
                return true;
            }
        }
    }
    return false;
}

// locate SMBIOS raw table in the remote process:
//   1) every loaded module image
//   2) private committed regions (SMBIOS buffer usually lives on the heap)
bool FindSmbiosTable(const RemoteProcess& proc, uint64_t& tableAddr, uint32_t& tableLen) {
    tableAddr = 0; tableLen = 0;

    // --- 1) module images
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, proc.Pid());
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                ranges.push_back({ reinterpret_cast<uint64_t>(me.modBaseAddr),
                                   static_cast<uint64_t>(me.modBaseSize) });
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    for (auto& r : ranges) {
        if (ScanRangeForSmbios(proc, r.first, r.second, tableAddr, tableLen)) {
            Log("SMBIOS: found in module image @0x%llX len=%u", tableAddr, tableLen);
            return true;
        }
    }

    // --- 2) private regions (heap) — bounded scan
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0x10000;
    const uint64_t kMaxAddr = 0x00007FFFFFFEFFFFULL;
    uint64_t scanned = 0;
    while (addr < kMaxAddr && scanned < (512ULL << 20)) {
        if (VirtualQueryEx(proc.Handle(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0)
            break;
        uint64_t regionSize = mbi.RegionSize;
        if (regionSize == 0) break;
        bool usable = (mbi.State == MEM_COMMIT) &&
                      (mbi.Protect == PAGE_READONLY || mbi.Protect == PAGE_READWRITE ||
                       mbi.Protect == PAGE_EXECUTE_READ || mbi.Protect == PAGE_EXECUTE_READWRITE ||
                       mbi.Protect == PAGE_WRITECOPY || mbi.Protect == PAGE_EXECUTE_WRITECOPY);
        if (usable && regionSize <= (64ULL << 20)) {
            scanned += regionSize;
            if (ScanRangeForSmbios(proc, reinterpret_cast<uint64_t>(mbi.BaseAddress),
                                   regionSize, tableAddr, tableLen)) {
                Log("SMBIOS: found in heap region @0x%llX len=%u (scanned %llu MB)",
                    tableAddr, tableLen, scanned >> 20);
                return true;
            }
        }
        addr = reinterpret_cast<uint64_t>(mbi.BaseAddress) + regionSize;
    }
    Log("SMBIOS: scan finished, nothing found (scanned %llu MB, %zu modules)",
        scanned >> 20, ranges.size());
    return false;
}

// patch a string inside SMBIOS table: find old string, replace with new (padded)
bool PatchSmbiosString(RemoteProcess& proc, uint64_t tableAddr, uint32_t tableLen,
                       const std::string& oldStr, const std::string& newStr, int& patched) {
    if (oldStr.empty() || newStr.empty()) return false;
    std::vector<uint8_t> buf(tableLen);
    size_t got = 0;
    if (!proc.ReadRaw(tableAddr, buf.data(), tableLen, got) || got != tableLen) return false;
    int hits = 0;
    for (size_t i = 0; i + oldStr.size() <= buf.size(); i++) {
        if (memcmp(buf.data() + i, oldStr.c_str(), oldStr.size()) == 0) {
            bool standalone = (i == 0) || (buf[i - 1] == 0);
            if (!standalone) continue;
            std::string rep = newStr;
            if (rep.size() < oldStr.size()) rep.append(oldStr.size() - rep.size(), ' ');
            else if (rep.size() > oldStr.size()) rep.resize(oldStr.size());
            std::vector<uint8_t> patch(rep.begin(), rep.end());
            patch.push_back(0);
            size_t w = 0;
            if (proc.WriteRaw(tableAddr + i, patch.data(), patch.size(), w) && w == patch.size()) {
                hits++;
            }
        }
    }
    patched += hits;
    return hits > 0;
}

} // namespace

bool SpoofSmbios(const Config& cfg, RemoteProcess& proc) {
    if (!cfg.smbios) { Log("SMBIOS spoof disabled"); return true; }

    uint64_t tableAddr = 0; uint32_t tableLen = 0;
    if (!FindSmbiosTable(proc, tableAddr, tableLen)) {
        LogWarn("SMBIOS: table not found in target (scan failed)");
        return false;
    }
    Log("SMBIOS: table @0x%llX len=%u", tableAddr, tableLen);

    if (cfg.dryRun) {
        // read the table and report which of our target strings are present
        std::vector<uint8_t> buf(tableLen);
        size_t got = 0;
        if (!proc.ReadRaw(tableAddr, buf.data(), tableLen, got) || got != tableLen) {
            LogWarn("SMBIOS: [dry-run] table read failed");
            return false;
        }
        struct { const char* label; const char* needle; } probes[] = {
            { "manufacturer 'INTEL'", "INTEL" },
            { "placeholder 'To Be Filled By O.E.M.'", "To Be Filled By O.E.M." },
        };
        int hits = 0;
        for (auto& p : probes) {
            size_t n = strlen(p.needle);
            int c = 0;
            for (size_t i = 0; i + n <= buf.size(); i++) {
                if (memcmp(buf.data() + i, p.needle, n) == 0 && (i == 0 || buf[i - 1] == 0)) c++;
            }
            Log("SMBIOS: [dry-run] %s -> %d match(es)", p.label, c);
            hits += c;
        }
        Log("SMBIOS: [dry-run] patchable strings found: %d", hits);
        return hits > 0;
    }

    int patched = 0;
    PatchSmbiosString(proc, tableAddr, tableLen, "INTEL", cfg.smbiosManufacturer, patched);
    PatchSmbiosString(proc, tableAddr, tableLen, "To Be Filled By O.E.M.", cfg.smbiosSerial, patched);
    PatchSmbiosString(proc, tableAddr, tableLen, "To Be Filled By O.E.M.", cfg.smbiosAsset, patched);
    PatchSmbiosString(proc, tableAddr, tableLen, "To Be Filled By O.E.M.", cfg.smbiosBoardSerial, patched);

    Log("SMBIOS: patched %d strings", patched);
    return patched > 0;
}

} // namespace polaria