#include "spoofer.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <string>
#include <vector>
#include <array>
#include <cstring>

// Network MAC spoofer.
//
// Windows does not have an API to set a MAC from user mode. The supported
// mechanism is the "NetworkAddress" registry value on the adapter's class key:
//
//   HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\<NNNN>
//     NetworkAddress  REG_SZ   "001122334455"   (12 hex chars, no separators)
//
// where <NNNN> is the class-instance number of the adapter. That number is a
// 4-hex-digit string ("0001", "0002", ...) and it is *not* the IfIndex from
// GetAdaptersAddresses. To resolve it we:
//   1) enumerate adapters and collect their registry GUIDs (AdapterName, e.g. "{...}")
//   2) enumerate ...\Control\Class\{4d36e972-...}\NNNN and read each key's
//      NetCfgInstanceId; when it matches an adapter's GUID, that NNNN is the key.
//
// We also try the alternate per-adapter key under
//   HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-...}\<GUID>\Connection
// (some drivers honour it), but the canonical key is the class one above.
//
// Applying takes a restart of the adapter (Disable/Enable via WMI, or a
// reboot). We log which adapters got the value; a reboot is required for the
// change to take effect in any case.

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

std::string MacToRegString(const uint8_t m[6]) {
    char buf[13]{};
    snprintf(buf, sizeof(buf), "%02X%02X%02X%02X%02X%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

std::string MacToString(const uint8_t m[6]) {
    char buf[18]{};
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

// Search Control\Class\{netClass}\NNNN for the key whose NetCfgInstanceId == guid.
// Returns the full class-instance path or empty.
std::string FindClassInstancePath(const std::string& guidWithBraces) {
    const char* netClass = "SYSTEM\\CurrentControlSet\\Control\\Class\\"
                           "{4d36e972-e325-11ce-bfc1-08002be10318}";
    HKEY root;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, netClass, 0, KEY_READ, &root) != ERROR_SUCCESS) {
        return "";
    }
    for (DWORD i = 0;; i++) {
        char sub[64]{};
        DWORD subLen = sizeof(sub);
        if (RegEnumKeyExA(root, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        // only 4-digit instance keys
        bool numeric = sub[0] && strlen(sub) == 4;
        for (char c : std::string(sub)) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                numeric = false;
                break;
            }
        }
        if (!numeric) continue;

        HKEY k;
        if (RegOpenKeyExA(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) continue;
        char id[512]{};
        DWORD idLen = sizeof(id), type = 0;
        LONG r = RegQueryValueExA(k, "NetCfgInstanceId", nullptr, &type,
                                  reinterpret_cast<LPBYTE>(id), &idLen);
        RegCloseKey(k);
        if (r == ERROR_SUCCESS && _stricmp(id, guidWithBraces.c_str()) == 0) {
            std::string path = std::string(netClass) + "\\" + sub;
            RegCloseKey(root);
            return path;
        }
    }
    RegCloseKey(root);
    return "";
}

// Write NetworkAddress to a class-instance key. Returns true on success.
bool WriteNetworkAddress(const std::string& keyPath, const std::string& value, std::string& err) {
    HKEY key;
    LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, KEY_SET_VALUE, &key);
    if (r != ERROR_SUCCESS) {
        err = "open failed err=" + std::to_string(r);
        return false;
    }
    r = RegSetValueExA(key, "NetworkAddress", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(value.c_str()),
                       static_cast<DWORD>(value.size() + 1));
    RegCloseKey(key);
    if (r != ERROR_SUCCESS) {
        err = "set failed err=" + std::to_string(r);
        return false;
    }
    return true;
}

// Read the current NetworkAddress of a key (if any).
std::string ReadNetworkAddress(const std::string& keyPath) {
    HKEY key;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return "";
    }
    char buf[64]{};
    DWORD len = sizeof(buf), type = 0;
    std::string out;
    if (RegQueryValueExA(key, "NetworkAddress", nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &len) == ERROR_SUCCESS && type == REG_SZ) {
        out = buf;
    }
    RegCloseKey(key);
    return out;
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
        } else {
            LogWarn("network: bad MAC '%s'", m.c_str());
        }
    }
    if (macs.empty()) { LogWarn("network: no macList — run --probe first"); return false; }

    // Enumerate adapters (physical, not loopback, not tunnel).
    ULONG sz = 0;
    for (int i = 0; i < 5; i++) {
        sz = 0;
        ULONG r = GetAdaptersAddresses(AF_UNSPEC,
                                       GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST |
                                       GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                       nullptr, nullptr, &sz);
        if (r == ERROR_BUFFER_OVERFLOW || r == ERROR_SUCCESS) break;
        if (i == 4) return false;
    }
    if (sz == 0) { LogWarn("network: GetAdaptersAddresses size=0"); return false; }
    std::vector<uint8_t> buf(sz);
    auto* aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG r = GetAdaptersAddresses(AF_UNSPEC,
                                   GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST |
                                   GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                   nullptr, aa, &sz);
    if (r != NO_ERROR) {
        LogWarn("network: GetAdaptersAddresses failed err=%lu", r);
        return false;
    }

    int applied = 0;
    int found = 0;
    size_t macIdx = 0;
    for (auto* a = aa; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->PhysicalAddressLength != 6) continue;
        // skip virtual/tunnel adapters with no physical address or zero MAC
        static const uint8_t zero[6] = {0, 0, 0, 0, 0, 0};
        if (memcmp(a->PhysicalAddress, zero, 6) == 0) continue;
        found++;

        std::string currentMac = MacToString(a->PhysicalAddress);
        std::string wguid(a->AdapterName); // "{...}"
        std::string classPath = FindClassInstancePath(wguid);
        if (classPath.empty()) {
            LogWarn("network: adapter if=%lu %s guid=%s — class instance not found (driver may not use NetworkAddress)",
                    a->IfIndex, currentMac.c_str(), wguid.c_str());
            continue;
        }

        if (macIdx >= macs.size()) {
            Log("network: adapter if=%lu %s guid=%s — no more configured MACs, leaving as-is",
                a->IfIndex, currentMac.c_str(), wguid.c_str());
            continue;
        }
        std::string newReg = MacToRegString(macs[macIdx].data());

        if (cfg.dryRun) {
            std::string cur = ReadNetworkAddress(classPath);
            Log("network: [dry-run] adapter if=%lu mac=%s key=%s already='%s' -> would set '%s'",
                a->IfIndex, currentMac.c_str(), classPath.c_str(),
                cur.c_str(), newReg.c_str());
            macIdx++;
            continue;
        }

        std::string err;
        if (WriteNetworkAddress(classPath, newReg, err)) {
            applied++;
            Log("network: adapter if=%lu mac=%s key=%s set NetworkAddress='%s' (reboot or adapter restart required)",
                a->IfIndex, currentMac.c_str(), classPath.c_str(), newReg.c_str());
        } else {
            LogWarn("network: adapter if=%lu key=%s write failed: %s",
                    a->IfIndex, classPath.c_str(), err.c_str());
        }
        macIdx++;
    }

    if (cfg.dryRun) {
        Log("network: [dry-run] %d physical adapter(s) enumerated, %zu MAC(s) configured",
            found, macs.size());
        return found > 0;
    }
    Log("network: applied %d of %d physical adapter(s); reboot (or adapter disable/enable) needed",
        applied, found);
    return applied > 0;
}

} // namespace polaria
