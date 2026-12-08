#include "spoofer.h"

#include <windows.h>
#include <string>
#include <fstream>
#include <sstream>

namespace polaria {

// minimal INI-style config parser: key=value, [section] ignored (flat keys)
static std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static std::vector<std::string> SplitCsv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ',')) {
        item = Trim(item);
        if (!item.empty()) out.push_back(item);
    }
    return out;
}

bool LoadConfig(const std::string& path, Config& out) {
    std::ifstream f(path);
    if (!f) { LogErr("config: cannot open %s", path.c_str()); return false; }
    std::string line;
    while (std::getline(f, line)) {
        line = Trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = Trim(line.substr(0, eq));
        std::string val = Trim(line.substr(eq + 1));

        if (key == "process") out.processName = val;
        else if (key == "pid") out.pid = static_cast<uint32_t>(strtoul(val.c_str(), nullptr, 10));
        else if (key == "hook_dll") out.hookDll = (val == "1" || val == "true");
        else if (key == "hook_dll_path") out.hookDllPath = val;
        else if (key == "volume_serial") out.volumeSerial = static_cast<uint32_t>(strtoul(val.c_str(), nullptr, 0));
        else if (key == "tpm_hook") out.tpmHook = (val == "1" || val == "true");
        else if (key == "smbios") out.smbios = (val == "1" || val == "true");
        else if (key == "smbios.manufacturer") out.smbiosManufacturer = val;
        else if (key == "smbios.product") out.smbiosProductName = val;
        else if (key == "smbios.version") out.smbiosVersion = val;
        else if (key == "smbios.serial") out.smbiosSerial = val;
        else if (key == "smbios.asset") out.smbiosAsset = val;
        else if (key == "smbios.board_serial") out.smbiosBoardSerial = val;
        else if (key == "disks") out.disks = (val == "1" || val == "true");
        else if (key == "volumes") out.volumes = (val == "1" || val == "true");
        else if (key == "network") out.network = (val == "1" || val == "true");
        else if (key == "uefi") out.uefi = (val == "1" || val == "true");
        else if (key == "tpm") out.tpm = (val == "1" || val == "true");
        else if (key == "dry_run") out.dryRun = (val == "1" || val == "true");
        else if (key == "verbose") out.verbose = (val == "1" || val == "true");
        else if (key == "target_image_size") out.targetImageSize = strtoull(val.c_str(), nullptr, 0);
        else if (key == "gffa_image_size") out.gffaImageSize = strtoull(val.c_str(), nullptr, 0);
        else if (key == "gffa_render_text_rva") out.gffaRenderTextRva = static_cast<uint32_t>(strtoul(val.c_str(), nullptr, 0));
        else if (key == "macs") out.macList = SplitCsv(val);
        else if (key == "disks.list") {
            // format: device|model|serial;device|model|serial
            for (auto& item : SplitCsv(val)) {
                size_t p1 = item.find('|');
                size_t p2 = item.find('|', p1 + 1);
                if (p1 != std::string::npos && p2 != std::string::npos) {
                    DiskSpoof d;
                    d.device = item.substr(0, p1);
                    d.model = item.substr(p1 + 1, p2 - p1 - 1);
                    d.serial = item.substr(p2 + 1);
                    out.diskList.push_back(d);
                }
            }
        }
        // uefi.vars: name=hexbytes;name=hexbytes
        else if (key == "uefi.vars") {
            for (auto& item : SplitCsv(val)) {
                size_t eq2 = item.find('=');
                if (eq2 == std::string::npos) continue;
                std::string name = item.substr(0, eq2);
                std::string hex = item.substr(eq2 + 1);
                std::vector<uint8_t> data;
                for (size_t i = 0; i + 1 < hex.size(); i += 2) {
                    data.push_back(static_cast<uint8_t>(strtoul(hex.substr(i, 2).c_str(), nullptr, 16)));
                }
                out.uefiVars.push_back({name, data});
            }
        }
    }
    Log("config: loaded %s", path.c_str());
    return true;
}

bool SaveProbe(const std::string& path, const Config& cfg) {
    std::ofstream f(path);
    if (!f) return false;
    f << "# PolariaSpoofer probe result — fill spoof values below\n";
    f << "process=" << cfg.processName << "\n";
    f << "pid=" << cfg.pid << "\n";
    f << "target_image_size=0x" << std::hex << cfg.targetImageSize << std::dec << "\n";
    f << "gffa_image_size=0x" << std::hex << cfg.gffaImageSize << std::dec << "\n";
    f << "gffa_render_text_rva=0x" << std::hex << cfg.gffaRenderTextRva << std::dec << "\n";
    f << "smbios=1\n";
    f << "smbios.manufacturer=" << cfg.smbiosManufacturer << "\n";
    f << "smbios.product=" << cfg.smbiosProductName << "\n";
    f << "smbios.version=" << cfg.smbiosVersion << "\n";
    f << "smbios.serial=" << cfg.smbiosSerial << "\n";
    f << "smbios.asset=" << cfg.smbiosAsset << "\n";
    f << "smbios.board_serial=" << cfg.smbiosBoardSerial << "\n";
    f << "disks=1\n";
    f << "disks.list=";
    for (size_t i = 0; i < cfg.diskList.size(); i++) {
        if (i) f << ",";
        f << cfg.diskList[i].device << "|" << cfg.diskList[i].model << "|" << cfg.diskList[i].serial;
    }
    f << "\n";
    f << "network=1\nmacs=";
    for (size_t i = 0; i < cfg.macList.size(); i++) {
        if (i) f << ",";
        f << cfg.macList[i];
    }
    f << "\n";
    f << "volumes=1\nuefi=1\ntpm=1\n";
    f << "dry_run=0\nverbose=1\n";
    Log("probe: saved to %s", path.c_str());
    return true;
}

} // namespace polaria