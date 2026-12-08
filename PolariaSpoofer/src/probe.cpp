#include "spoofer.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winioctl.h>
#include <string>
#include <vector>
#include <cstring>
#include <cstdio>

// Probe: measures real hardware IDs from the local machine (not the target).
// Used to fill config with real values before spoofing.

namespace polaria {

namespace {

bool EnablePrivilege(const wchar_t* name) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    TOKEN_PRIVILEGES tp{};
    if (!LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid)) {
        CloseHandle(tok); return false;
    }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(tok);
    return ok && GetLastError() != ERROR_NOT_ALL_ASSIGNED;
}

// read SMBIOS via GetSystemFirmwareTable('RSMB')
bool ProbeSmbios(ProbeResult& out) {
    UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz == 0) { LogWarn("probe: GetSystemFirmwareTable('RSMB') size=0"); return false; }
    std::vector<uint8_t> buf(sz);
    UINT got = GetSystemFirmwareTable('RSMB', 0, buf.data(), sz);
    if (got < 8) { LogWarn("probe: RSMB read failed"); return false; }
    // RawSMBIOSData: byte Used20CallingMethod, byte MajorVersion, byte MinorVersion,
    //               DWORD Length, byte SMBIOSTableData[]
    uint32_t len = *reinterpret_cast<uint32_t*>(buf.data() + 4);
    uint8_t* p = buf.data() + 8;
    uint8_t* end = buf.data() + 8 + len;
    while (p + 4 <= end) {
        uint8_t type = p[0], length = p[1];
        if (length < 4) break;
        uint8_t* fmtEnd = p + length;
        // string-set
        uint8_t* s = fmtEnd;
        std::vector<std::string> strings;
        while (s + 1 < end) {
            if (s[0] == 0) { if (s[1] == 0) { s += 2; break; } }
            std::string str;
            while (s < end && *s) str.push_back(*s++);
            strings.push_back(str);
            if (s < end && *s == 0) s++;
        }
        auto strAt = [&](int idx) -> std::string {
            if (idx <= 0 || idx > (int)strings.size()) return "";
            return strings[idx - 1];
        };
        if (type == 0 && length >= 0x12) {
            out.smbiosManufacturer = strAt(p[0x04]);
            out.smbiosProductName = strAt(p[0x05]);
            out.smbiosVersion = strAt(p[0x06]);
            out.smbiosSerial = strAt(p[0x07]);
        } else if (type == 1 && length >= 0x19) {
            // SMBIOS 2.1+ System Information:
            //   0x04 Manufacturer, 0x05 Product Name, 0x06 Version, 0x07 Serial
            //   0x19 SKU Number, 0x1A Family (strings; no Asset Tag in type 1)
            out.smbiosManufacturer = strAt(p[0x04]);
            out.smbiosProductName = strAt(p[0x05]);
            out.smbiosVersion = strAt(p[0x06]);
            out.smbiosSerial = strAt(p[0x07]);
        } else if (type == 2 && length >= 0x09) {
            // SMBIOS 2.0+ Baseboard:
            //   0x04 Manufacturer, 0x05 Product, 0x06 Version,
            //   0x07 Serial Number, 0x08 Asset Tag
            out.smbiosBoardSerial = strAt(p[0x07]);
            out.smbiosAsset = strAt(p[0x08]);
        }
        p = s;
        if (type == 127) break;
    }
    Log("probe: SMBIOS mfr='%s' product='%s' serial='%s' asset='%s' board='%s'",
        out.smbiosManufacturer.c_str(), out.smbiosProductName.c_str(),
        out.smbiosSerial.c_str(), out.smbiosAsset.c_str(), out.smbiosBoardSerial.c_str());
    return true;
}

bool ProbeDisks(ProbeResult& out) {
    for (int i = 0; i < 32; i++) {
        char dev[64];
        snprintf(dev, sizeof(dev), "\\\\.\\PhysicalDrive%d", i);
        HANDLE h = CreateFileA(dev, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            // no such device — stop only after several consecutive misses past 0
            if (i > 3) break;
            continue;
        }
        // Ask Windows who this device is first — works without admin.
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        STORAGE_DESCRIPTOR_HEADER hdr{};
        DWORD br = 0;
        char model[128]{}, serial[128]{};
        bool haveProps = false;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                            &hdr, sizeof(hdr), &br, nullptr) && hdr.Size > 0) {
            std::vector<uint8_t> desc(hdr.Size);
            if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                                desc.data(), hdr.Size, &br, nullptr)) {
                auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(desc.data());
                if (d->ProductIdOffset) memcpy(model, desc.data() + d->ProductIdOffset, sizeof(model) - 1);
                if (d->SerialNumberOffset) memcpy(serial, desc.data() + d->SerialNumberOffset, sizeof(serial) - 1);
                haveProps = true;
            }
        }

        uint8_t id[512]{};
        DWORD ibr = 0;
        bool haveIdentify = DeviceIoControl(h, 0x4D004, nullptr, 0, id, sizeof(id), &ibr, nullptr) && ibr >= 512;
        if (haveIdentify) {
            char im[41]{}, is[21]{};
            for (int w = 0; w < 20; w++) { im[w * 2] = id[(27 + w) * 2 + 1]; im[w * 2 + 1] = id[(27 + w) * 2]; }
            for (int w = 0; w < 10; w++) { is[w * 2] = id[(10 + w) * 2 + 1]; is[w * 2 + 1] = id[(10 + w) * 2]; }
            if (!haveProps || model[0] == 0) memcpy(model, im, 40);
            if (!haveProps || serial[0] == 0) memcpy(serial, is, 20);
        }

        CloseHandle(h);
        if (!haveProps && !haveIdentify) {
            LogWarn("probe: %s opened but no descriptor (need admin? err=%lu)", dev, GetLastError());
            continue;
        }

        ProbeResult::Disk d;
        d.device = dev;
        d.model = model;
        d.serial = serial;
        for (auto* s : { &d.model, &d.serial }) {
            while (!s->empty() && (s->back() == ' ' || s->back() == '\0')) s->pop_back();
            while (!s->empty() && (s->front() == ' ' || s->front() == '\0')) s->erase(s->begin());
        }
        out.disks.push_back(d);
        Log("probe: disk %s model='%s' serial='%s' (identify=%d props=%d)",
            dev, d.model.c_str(), d.serial.c_str(), (int)haveIdentify, (int)haveProps);
    }
    if (out.disks.empty()) LogWarn("probe: no physical drives enumerated");
    return !out.disks.empty();
}

bool ProbeNetwork(ProbeResult& out) {
    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &sz);
    if (sz == 0) return false;
    std::vector<uint8_t> buf(sz);
    auto* aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, aa, &sz) != NO_ERROR) return false;
    for (auto* a = aa; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->PhysicalAddressLength != 6) continue;
        char mac[18];
        snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                 a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
                 a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
        out.macs.push_back(mac);
        Log("probe: mac %s if=%u", mac, a->IfIndex);
    }
    return !out.macs.empty();
}

} // namespace

bool RunProbe(ProbeResult& out) {
    Log("probe: measuring local hardware...");
    ProbeSmbios(out);
    ProbeDisks(out);
    ProbeNetwork(out);
    return true;
}

} // namespace polaria