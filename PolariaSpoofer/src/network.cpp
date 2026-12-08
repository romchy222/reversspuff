#include "spoofer.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <string>
#include <vector>
#include <array>
#include <cstring>

// Network MAC spoofer: enumerates adapters and applies fake MACs.
// Observed in loader-direct.log: SendARP / GetAdaptersAddresses hooks.

namespace polaria {

namespace {

bool ParseMac(const std::string& s, uint8_t out[6]) {
    if (s.size() != 17) return false;
    auto hex = [](int c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 6; i++) {
        int h = hex(s[i * 3]), l = hex(s[i * 3 + 1]);
        if (h < 0 || l < 0) return false;
        out[i] = static_cast<uint8_t>(h * 16 + l);
        if (i < 5 && s[i * 3 + 2] != ':') return false;
    }
    return true;
}

} // namespace

bool SpoofNetwork(const Config& cfg) {
    if (!cfg.network) { Log("network spoof disabled"); return true; }

    std::vector<std::array<uint8_t, 6>> macs;
    for (const auto& m : cfg.macList) {
        uint8_t b[6];
        if (ParseMac(m, b)) {
            std::array<uint8_t, 6> arr;
            memcpy(arr.data(), b, 6);
            macs.push_back(arr);
        }
        else LogWarn("network: bad MAC '%s'", m.c_str());
    }
    if (macs.empty()) { LogWarn("network: no macList — run --probe first"); return false; }

    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &sz);
    if (sz == 0) { LogWarn("network: no adapters"); return false; }
    std::vector<uint8_t> buf(sz);
    auto* aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, aa, &sz) != NO_ERROR) {
        LogWarn("network: GetAdaptersAddresses failed"); return false;
    }

    int idx = 0;
    int found = 0;
    for (auto* a = aa; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->PhysicalAddressLength != 6) continue;
        found++;
        char cur[18]{};
        snprintf(cur, sizeof(cur), "%02X:%02X:%02X:%02X:%02X:%02X",
                 a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
                 a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
        char regPath[256];
        snprintf(regPath, sizeof(regPath),
                 "SYSTEM\\CurrentControlSet\\Control\\Network\\{4d36e972-e325-11ce-bfc1-08002be10318}\\%04u",
                 a->IfIndex);
        char clsPath[256];
        snprintf(clsPath, sizeof(clsPath),
                 "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}\\%04u",
                 a->IfIndex);

        if (cfg.dryRun) {
            HKEY probeKey;
            LONG canWrite = RegOpenKeyExA(HKEY_LOCAL_MACHINE, clsPath, 0, KEY_SET_VALUE, &probeKey);
            if (canWrite == ERROR_SUCCESS) RegCloseKey(probeKey);
            Log("network: [dry-run] adapter if=%u cur=%s classKey=%s writable=%s",
                a->IfIndex, cur, clsPath, canWrite == ERROR_SUCCESS ? "yes" : "NO");
            continue;
        }

        if (idx >= (int)macs.size()) { idx++; continue; }
        HKEY key;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, clsPath, 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
            const uint8_t* m = macs[idx].data();
            if (RegSetValueExA(key, "NetworkAddress", 0, REG_SZ, m, 6) == ERROR_SUCCESS) {
                Log("network: adapter %u MAC %s -> %02X:%02X:%02X:%02X:%02X:%02X (registry)",
                    a->IfIndex, cur, m[0], m[1], m[2], m[3], m[4], m[5]);
            } else {
                LogWarn("network: RegSetValueEx failed err=%lu", GetLastError());
            }
            RegCloseKey(key);
        } else {
            LogWarn("network: cannot open class key for if=%u err=%lu", a->IfIndex, GetLastError());
        }
        idx++;
    }
    if (cfg.dryRun) {
        Log("network: [dry-run] %d physical adapter(s) found, %zu MAC(s) configured",
            found, macs.size());
        return found > 0;
    }
    Log("network: applied %d MACs (driver reset/reboot may be needed)", idx);
    return idx > 0;
}

} // namespace polaria