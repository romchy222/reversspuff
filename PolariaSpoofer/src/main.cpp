#include "spoofer.h"

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>

using namespace polaria;

static void PrintUsage() {
    printf(
        "PolariaSpoofer — external hardware-ID spoofer\n"
        "\n"
        "Usage:\n"
        "  PolariaSpoofer.exe --config <file>           run with config\n"
        "  PolariaSpoofer.exe --probe [--out <file>]    measure hardware, save config\n"
        "  PolariaSpoofer.exe --config <file> --dry     log only, no writes\n"
        "  PolariaSpoofer.exe --config <file> --pid N   target explicit pid\n"
        "\n"
        "Config keys (flat INI):\n"
        "  process=sarurn.exe          target process name\n"
        "  smbios=1                    enable SMBIOS spoof\n"
        "  smbios.manufacturer=...     spoofed SMBIOS strings\n"
        "  smbios.product=...\n"
        "  smbios.serial=...\n"
        "  disks=1                     enable disk IDENTIFY spoof\n"
        "  disks.list=dev|model|serial;dev|model|serial\n"
        "  network=1                   enable MAC spoof\n"
        "  macs=AA:BB:CC:DD:EE:FF\n"
        "  uefi=1                      enable UEFI var spoof\n"
        "  tpm=1                       enable TPM detection\n"
        "  hook_dll=1                  inject PolariaHook.dll (internal mode)\n"
        "  hook_dll_path=path          path to PolariaHook.dll\n"
        "  volume_serial=0xDEADBEEF    fake volume serial (enables 0x4D0000 hook)\n"
        "  tpm_hook=1                  enable tbs.dll IAT hooks\n"
        "  target_image_size=0x2B71000 build validation (0=skip)\n"
        "  gffa_image_size=0x5E1A000   GFFA build validation (0=skip)\n"
        "  dry_run=1                   log only\n"
        "\n"
        "Sources spoofed (from SaturnFree loader-direct.log):\n"
        "  SMBIOS type 0/1/2/4, disk IDENTIFY (IOCTL 0x4D004),\n"
        "  volume serial (IOCTL 0x4D0000), UEFI vars, TPM (tbs.dll), MAC\n"
    );
}

int main(int argc, char** argv) {
    std::string configFile;
    std::string probeOut = "spoofer.probe.cfg";
    bool doProbe = false;
    bool dryRun = false;
    uint32_t pid = 0;

    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--help" || a == "-h") { PrintUsage(); return 0; }
        else if (a == "--probe") doProbe = true;
        else if (a == "--dry") dryRun = true;
        else if (a == "--config" && i + 1 < argc) configFile = argv[++i];
        else if (a == "--out" && i + 1 < argc) probeOut = argv[++i];
        else if (a == "--pid" && i + 1 < argc) pid = static_cast<uint32_t>(atoi(argv[++i]));
    }

    if (doProbe) {
        ProbeResult pr;
        if (!RunProbe(pr)) { LogErr("probe failed"); return 1; }
        Config cfg;
        cfg.processName = "sarurn.exe";
        cfg.smbiosManufacturer = pr.smbiosManufacturer;
        cfg.smbiosProductName = pr.smbiosProductName;
        cfg.smbiosVersion = pr.smbiosVersion;
        cfg.smbiosSerial = pr.smbiosSerial;
        cfg.smbiosAsset = pr.smbiosAsset;
        cfg.smbiosBoardSerial = pr.smbiosBoardSerial;
        for (auto& d : pr.disks) cfg.diskList.push_back({d.device, d.model, d.serial});
        cfg.macList = pr.macs;
        cfg.targetImageSize = pr.targetImageSize;
        cfg.gffaImageSize = pr.gffaImageSize;
        cfg.gffaRenderTextRva = pr.gffaRenderTextRva;
        if (!SaveProbe(probeOut, cfg)) { LogErr("cannot save probe"); return 1; }
        printf("\n[+] Probe saved to %s — edit spoof values, then run with --config\n", probeOut.c_str());
        return 0;
    }

    if (configFile.empty()) { PrintUsage(); return 1; }

    Config cfg;
    if (!LoadConfig(configFile, cfg)) return 1;
    if (dryRun) cfg.dryRun = true;
    if (pid) cfg.pid = pid;

    // open target
    RemoteProcess proc;
    if (cfg.pid) {
        if (!proc.OpenByPid(cfg.pid)) return 1;
    } else if (!cfg.processName.empty()) {
        if (!proc.OpenByName(cfg.processName)) {
            LogErr("target '%s' not found — start it first", cfg.processName.c_str());
            return 1;
        }
    } else {
        LogErr("no process specified in config");
        return 1;
    }
    Log("target: pid=%u", proc.Pid());

    // validate build identity if configured
    if (cfg.targetImageSize || cfg.gffaImageSize) {
        if (!ValidateTarget(cfg, proc)) {
            LogErr("build validation FAILED — config does not match target build");
            return 2;
        }
    }

    // run spoofers
    bool ok = true;
    ok &= SpoofSmbios(cfg, proc);
    ok &= SpoofDisks(cfg);
    ok &= SpoofVolumes(cfg);
    ok &= SpoofNetwork(cfg);
    ok &= SpoofUefi(cfg);
    ok &= SpoofTpm(cfg, proc);

    // internal hook DLL injection
    if (cfg.hookDll && !cfg.hookDllPath.empty()) {
        if (WriteHookConfig(cfg)) {
            std::wstring wdll(cfg.hookDllPath.begin(), cfg.hookDllPath.end());
            if (proc.InjectDll(wdll)) {
                Log("[+] PolariaHook.dll injected (volumes=%d tpm=%d)",
                    cfg.volumeSerial != 0, cfg.tpmHook);
            } else {
                LogErr("[!] PolariaHook.dll injection failed");
                ok = false;
            }
        } else {
            LogErr("[!] HookConfig write failed");
            ok = false;
        }
    }

    Log(ok ? "[+] spoof complete" : "[!] spoof finished with warnings");
    return ok ? 0 : 3;
}