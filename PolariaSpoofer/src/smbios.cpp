#include "spoofer.h"

#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <cstring>
#include <algorithm>

// SMBIOS spoofer.
//
// The target process (sarurn.exe) gets its SMBIOS raw table from
// GetSystemFirmwareTable('RSMB', 0) and keeps it on the heap. We locate that
// buffer inside the target's address space and patch the string-set (ASCII
// strings) of structures type 0/1/2 in place. Because the buffer is a snapshot
// owned by the target, patching the string bytes there changes what the target
// reads when it parses SMBIOS.
//
// Design rules (why this version, not the previous one):
//   * Patch by structure type + format offset (index into the string-set),
//     never by searching for a substring like "To Be Filled By O.E.M." — that
//     collapsed System serial / Asset tag / Baseboard serial onto one value.
//   * Never change the length of a string-set. The table is fixed at the
//     target's buffer size, so we write exactly as many bytes as the original
//     string had: pad with spaces, truncate longer values.
//   * SMBIOS structures:
//       type 0 (BIOS):      offset 0x04=Manufacturer, 0x05=Version, 0x06=ReleaseDate, 0x07=SerialNumber
//       type 1 (System):    offset 0x04=Manufacturer, 0x05=ProductName, 0x06=Version,
//                           0x07=SerialNumber, 0x18=SKU, 0x19=Family
//                           (asset tag is 0x08 in length>=0x09, reads of "AssetTag" at 0x08)
//       type 2 (Baseboard): offset 0x07=SerialNumber, 0x08=AssetTag
//                           (board serial is at 0x07, board manufacturer at 0x04)
//   * Each format string field is a 1-based index into the structure's
//     string-set; index 0 means "no string" and we leave it alone.

namespace polaria {

namespace {

#pragma pack(push, 1)
struct SmBiosHeader { uint8_t type, length; uint16_t handle; };
#pragma pack(pop)

// Sanity bounds for any single structure / its string-set.
constexpr uint32_t kMaxStructLen   = 0x400;   // real SMBIOS structures are < 256
constexpr uint32_t kMaxStringBytes = 0x2000;  // string-set cap per structure
constexpr uint32_t kMaxTableLen    = 0x10000; // whole SMBIOS table cap
constexpr uint32_t kMinType0Len    = 0x12;    // SMBIOS 2.0 type 0
constexpr uint32_t kMaxType0Len    = 0x40;

// Walk one SMBIOS table inside the target's address space.
// Table layout (RawSMBIOSData):
//   0x00 BYTE Used20CallingMethod
//   0x01 BYTE MajorVersion
//   0x02 BYTE MinorVersion
//   0x03 BYTE DmiRevision
//   0x04 DWORD Length             <- little-endian length of the SMBIOSTableData
//   0x08 BYTE SMBIOSTableData[]
//
// We only trust the layout when:
//   - length is in [0x40, 0x10000)
//   - the first structure is type 0 with a plausible length (0x12..0x40)
//   - the walk reaches type 127 and saw a type 1 along the way
// This is structural detection, no '_SM_' anchor (that lives in the ROM, not
// in the process buffer).

struct SmbiosTable {
    uint64_t addr;        // address of SMBIOSTableData[] in target
    uint32_t len;         // walked length of SMBIOSTableData[]
};

// Read [addr, addr+n) from the target and verify the read was complete.
bool ReadFromTarget(const RemoteProcess& proc, uint64_t addr, void* buf, size_t n) {
    size_t got = 0;
    return proc.ReadRaw(addr, buf, n, got) && got == n;
}

bool WriteFromTarget(const RemoteProcess& proc, uint64_t addr, void* buf, size_t n) {
    size_t wrote = 0;
    return proc.WriteRaw(addr, buf, n, wrote) && wrote == n;
}

// Parse one header at target address p. Fills header and advances p past the
// structure's string-set. Returns false on any structural problem.
bool WalkOne(const RemoteProcess& proc, uint64_t& p, SmBiosHeader& h) {
    if (!proc.Read(p, h)) return false;
    if (h.length < 4 || h.length > kMaxStructLen) return false;
    p += h.length;
    // strings: ASCII, zero-terminated each, set ends with an extra zero
    uint32_t read = 0;
    while (read < kMaxStringBytes) {
        uint8_t b = 0;
        if (!proc.Read(p, b)) return false;
        if (b == 0) {
            uint8_t b2 = 0;
            if (!proc.Read(p + 1, b2)) return false;
            if (b2 == 0) { p += 2; return true; }
        }
        p++;
        read++;
    }
    return false; // no double-NUL terminator
}

// Given a candidate address where SMBIOSTableData might start, validate by
// walking structures. Returns the walked length on success, 0 on failure.
uint32_t ValidateTableAt(const RemoteProcess& proc, uint64_t tableAddr) {
    uint64_t p = tableAddr;
    bool sawType1 = false;
    uint32_t walked = 0;
    for (int guard = 0; guard < 256; guard++) {
        SmBiosHeader h{};
        if (!WalkOne(proc, p, h)) return 0;
        if (guard == 0) {
            if (h.type != 0) return 0;
            if (h.length < kMinType0Len || h.length > kMaxType0Len) return 0;
        }
        if (h.type == 1) sawType1 = true;
        walked = static_cast<uint32_t>(p - tableAddr);
        if (walked > kMaxTableLen) return 0;
        if (h.type == 127) break;
    }
    if (!sawType1) return 0;
    if (walked < 0x60) return 0; // a real table with type0+type1+... is larger
    return walked;
}

// Scan one memory range of the target for a valid SMBIOS table. We test
// candidate *table-data* addresses: either a bare type-0 at the candidate, or
// RawSMBIOSData framing (length at +4, data at +8). The check is cheap (a
// handful of ReadProcessMemory calls per candidate), so scanning private
// regions is feasible even though we read one byte at a time.
bool ScanRangeForSmbios(const RemoteProcess& proc, uint64_t base, uint64_t size,
                        SmbiosTable& out) {
    // Read a chunk; only scan byte offsets within it. A table may straddle a
    // chunk boundary, so consecutive reads overlap by 16 bytes (enough to see
    // a RawSMBIOSData header + type-0 start again).
    constexpr size_t kChunk = 0x10000;
    constexpr size_t kOverlap = 16;
    std::vector<uint8_t> buf(kChunk + kOverlap);
    for (uint64_t off = 0; off < size; off += kChunk) {
        size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), size - off));
        size_t got = 0;
        if (!proc.ReadRaw(base + off, buf.data(), want, got) || got < 12) continue;

        for (size_t i = 0; i + 12 <= got; i++) {
            // (a) RawSMBIOSData framing: DWORD length at +4, type-0 at +8
            uint32_t len = 0;
            std::memcpy(&len, buf.data() + i + 4, sizeof(len));
            if (len > 0x40 && len < kMaxTableLen && i + 12 <= got) {
                uint8_t t = buf[i + 8], l = buf[i + 9];
                if (t == 0x00 && l >= kMinType0Len && l <= kMaxType0Len) {
                    uint64_t tableAddr = base + off + i + 8;
                    uint32_t walked = ValidateTableAt(proc, tableAddr);
                    if (walked) {
                        out.addr = tableAddr;
                        // use the smaller of declared and walked so we never
                        // over-run the caller's buffer
                        out.len = std::min<uint32_t>(walked, len);
                        return true;
                    }
                }
            }
            // (b) bare table: type-0 at the candidate
            if (buf[i] == 0x00 && buf[i + 1] >= kMinType0Len && buf[i + 1] <= kMaxType0Len) {
                uint64_t tableAddr = base + off + i;
                uint32_t walked = ValidateTableAt(proc, tableAddr);
                if (walked) {
                    out.addr = tableAddr;
                    out.len = walked;
                    return true;
                }
            }
        }
    }
    return false;
}

// Try modules first (SMBIOS sometimes lives in a module image) then private
// committed regions (the usual location for GetSystemFirmwareTable buffers).
bool FindSmbiosTable(const RemoteProcess& proc, SmbiosTable& out) {
    out.addr = 0;
    out.len = 0;

    // --- modules
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, proc.Pid());
        if (snap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W me{};
            me.dwSize = sizeof(me);
            if (Module32FirstW(snap, &me)) {
                do {
                    uint64_t b = reinterpret_cast<uint64_t>(me.modBaseAddr);
                    uint64_t s = static_cast<uint64_t>(me.modBaseSize);
                    if (ScanRangeForSmbios(proc, b, s, out)) {
                        CloseHandle(snap);
                        Log("SMBIOS: found in module @0x%llX len=%u", out.addr, out.len);
                        return true;
                    }
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
        }
    }

    // --- private committed regions
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0x10000;
    const uint64_t kMaxAddr = 0x00007FFFFFFEFFFFULL;
    uint64_t scanned = 0;
    uint64_t regionsSeen = 0;
    DWORD lastErr = 0;
    while (addr < kMaxAddr && scanned < (1024ULL << 20)) {
        SIZE_T q = VirtualQueryEx(proc.Handle(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
        if (q == 0) { lastErr = GetLastError(); break; }
        regionsSeen++;
        uint64_t regionSize = mbi.RegionSize;
        if (regionSize == 0) break;
        uint64_t baseAddr = reinterpret_cast<uint64_t>(mbi.BaseAddress);

        unsigned prot = mbi.Protect & 0xFF;
        bool usable = (mbi.State == MEM_COMMIT) &&
                      (prot == PAGE_READONLY || prot == PAGE_READWRITE ||
                       prot == PAGE_EXECUTE_READ || prot == PAGE_EXECUTE_READWRITE ||
                       prot == PAGE_WRITECOPY || prot == PAGE_EXECUTE_WRITECOPY) &&
                      (mbi.Protect & PAGE_GUARD) == 0;
        if (usable && regionSize <= (256ULL << 20)) {
            scanned += regionSize;
            if (ScanRangeForSmbios(proc, baseAddr, regionSize, out)) {
                Log("SMBIOS: found in region @0x%llX len=%u (scanned %llu MB, %llu regions)",
                    out.addr, out.len, scanned >> 20, regionsSeen);
                return true;
            }
        }
        uint64_t next = baseAddr + regionSize;
        if (next <= addr) break; // no forward progress
        addr = next;
    }
    Log("SMBIOS: scan done — %llu regions, %llu MB scanned, lastErr=%lu",
        regionsSeen, scanned >> 20, lastErr);
    return false;
}

// Which structure type and which offset inside the format area carries a given
// string-set index. We patch by structure type, not by substring: the caller
// names what to overwrite (type, format offset, new string).
struct FieldTarget {
    uint8_t type;
    uint8_t formatOffset;  // byte inside the format area holding the string index
};

// Walk the table and, for each requested (type, offset) field, replace the
// string it points at with newStr — preserving the original string length.
// Returns number of strings actually written.
int PatchFields(const RemoteProcess& proc, const SmbiosTable& table,
                const std::vector<std::pair<FieldTarget, std::string>>& fields,
                bool dryRun) {
    if (!table.addr || !table.len) return 0;
    std::vector<uint8_t> tableData(table.len);
    if (!ReadFromTarget(proc, table.addr, tableData.data(), table.len)) return 0;

    int patched = 0;
    // local cursor into the local copy
    uint64_t p = 0; // offset from table start
    for (int guard = 0; guard < 256; guard++) {
        if (p + 4 > table.len) break;
        uint8_t type = tableData[p];
        uint8_t length = tableData[p + 1];
        if (length < 4 || p + length > table.len) break;

        // collect the string-set of this structure
        uint64_t fmtStart = p;
        uint64_t fmtEnd = p + length;
        if (fmtEnd > table.len) break;

        // find end of string-set (double zero) within the buffer
        uint64_t setStart = fmtEnd;
        uint64_t setEnd = setStart;
        while (setEnd + 1 < table.len) {
            if (tableData[setEnd] == 0 && tableData[setEnd + 1] == 0) {
                setEnd += 2;
                break;
            }
            setEnd++;
        }
        // setEnd now points just past the double zero
        // string k (1-based) starts at setStart + (byte offset within set)
        // scan for our fields on this structure
        for (auto& [field, newStr] : fields) {
            if (field.type != type) continue;
            uint64_t fieldOff = fmtStart + field.formatOffset;
            if (fieldOff + 1 > fmtEnd) continue;
            uint8_t idx = tableData[fieldOff];
            if (idx == 0) continue; // field has no string
            // locate string idx in set
            uint64_t s = setStart;
            uint8_t cur = 1;
            while (s < setEnd && cur < idx) {
                while (s < setEnd && tableData[s] != 0) s++;
                s++; // skip the NUL
                cur++;
            }
            if (s >= setEnd) continue; // idx out of range
            uint64_t strStart = s;
            uint64_t strLen = 0;
            while (strStart + strLen < setEnd && tableData[strStart + strLen] != 0) strLen++;
            if (strLen == 0) continue;

            // build replacement padded/truncated to exactly strLen bytes + NUL
            std::string rep = newStr;
            if (rep.size() < strLen) rep.append(strLen - rep.size(), ' ');
            else if (rep.size() > strLen) rep.resize(strLen);
            std::string current(reinterpret_cast<const char*>(&tableData[strStart]), strLen);
            std::vector<uint8_t> patch(rep.begin(), rep.end());
            patch.push_back(0);

            if (dryRun) {
                Log("SMBIOS: [dry-run] type=%u off=0x%02X str_idx=%u cur='%s' -> '%s'",
                    type, field.formatOffset, idx, current.c_str(), rep.c_str());
                continue;
            }
            size_t wrote = 0;
            if (proc.WriteRaw(table.addr + strStart, patch.data(), patch.size(), wrote) &&
                wrote == patch.size()) {
                // keep local copy in sync so later fields see the new bytes
                memcpy(&tableData[strStart], patch.data(), patch.size());
                patched++;
                Log("SMBIOS: type=%u off=0x%02X idx=%u '%s' -> '%s'",
                    type, field.formatOffset, idx, current.c_str(), rep.c_str());
            }
        }

        p = setEnd;
        if (type == 127) break;
    }
    return patched;
}

} // namespace

bool SpoofSmbios(const Config& cfg, RemoteProcess& proc) {
    if (!cfg.smbios) { Log("SMBIOS spoof disabled"); return true; }

    SmbiosTable table{};
    if (!FindSmbiosTable(proc, table)) {
        LogWarn("SMBIOS: table not found in target (scan failed)");
        return false;
    }
    Log("SMBIOS: table @0x%llX len=%u", table.addr, table.len);

    // Fields we rewrite. Only those whose config value is non-empty.
    // Note: type 0 (BIOS), type 1 (System), type 2 (Baseboard).
    using FT = FieldTarget;
    std::vector<std::pair<FT, std::string>> fields;
    if (!cfg.smbiosManufacturer.empty()) {
        fields.push_back({{0, 0x04}, cfg.smbiosManufacturer});
        fields.push_back({{1, 0x04}, cfg.smbiosManufacturer});
    }
    if (!cfg.smbiosSerial.empty()) {
        fields.push_back({{1, 0x07}, cfg.smbiosSerial});
    }
    if (!cfg.smbiosAsset.empty()) {
        fields.push_back({{2, 0x08}, cfg.smbiosAsset});
    }
    if (!cfg.smbiosBoardSerial.empty()) {
        fields.push_back({{2, 0x07}, cfg.smbiosBoardSerial});
    }
    // product name -> type 1 offset 0x05, version -> type 1 offset 0x06
    if (!cfg.smbiosProductName.empty()) {
        fields.push_back({{1, 0x05}, cfg.smbiosProductName});
    }
    if (!cfg.smbiosVersion.empty()) {
        fields.push_back({{1, 0x06}, cfg.smbiosVersion});
    }

    if (fields.empty()) {
        LogWarn("SMBIOS: no replacement fields configured");
        return false;
    }

    if (cfg.dryRun) {
        PatchFields(proc, table, fields, true);
        return true;
    }

    int patched = PatchFields(proc, table, fields, false);
    Log("SMBIOS: patched %d string(s)", patched);
    return patched > 0;
}

} // namespace polaria
