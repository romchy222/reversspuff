#include "spoofer.h"

#include <windows.h>
#include <string>

// TPM spoofer: hooks tbs.dll calls in the target process (external mode can
// only log; real spoof needs IAT patch of Tbsip_* / Tbsi_* in the target).
//
// Observed in loader-direct.log:
//   [HOOK] substituted tbs.dll!Tbsip_Submit_Command
//   [HOOK] substituted tbs.dll!Tbsi_Get_OwnerAuth
//   [HOOK] substituted tbs.dll!Tbsi_Context_Create
//   [HOOK] substituted tbs.dll!Tbsi_GetDeviceInfo
//
// Saturn stage2 uses these to read TPM EK/Attestation keys. External tool
// cannot intercept these without injecting a DLL. This module reports the
// situation and (if config.tpm) attempts to locate the tbs.dll module in
// the target for future internal-hook integration.

namespace polaria {

bool SpoofTpm(const Config& cfg, const RemoteProcess& proc) {
    if (!cfg.tpm) { Log("tpm spoof disabled"); return true; }
    if (cfg.dryRun) { Log("tpm: dry-run"); return true; }

    // external mode: detect tbs.dll presence in target, report hook points
    uint64_t base = 0, size = 0;
    if (proc.ModuleBase("tbs.dll", base, size)) {
        Log("tpm: tbs.dll @0x%llX size=0x%llX — hook points:", base, size);
        Log("tpm:   Tbsip_Submit_Command  (ordinal/name in IAT)");
        Log("tpm:   Tbsi_Get_OwnerAuth");
        Log("tpm:   Tbsi_Context_Create");
        Log("tpm:   Tbsi_GetDeviceInfo");
        LogWarn("tpm: external mode cannot intercept tbs.dll calls — needs internal DLL hook");
        return false;
    } else {
        Log("tpm: tbs.dll not loaded in target (TPM may not be used)");
        return true;
    }
}

} // namespace polaria