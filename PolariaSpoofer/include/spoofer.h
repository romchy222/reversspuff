#pragma once
// PolariaSpoofer — external hardware-ID spoofer
// Targets the sources observed in SaturnFree loader-direct.log:
//   SMBIOS (GetSystemFirmwareTable 'IPCA'/'RSMB'), disk IDENTIFY (IOCTL 0x4D004),
//   volume serial (IOCTL 0x4D0000), UEFI vars, TPM (tbs.dll), network MAC.
// All build-dependent values live in Config; probe mode measures them at runtime.

#include <cstdint>
#include <string>
#include <vector>

namespace polaria {

// ---- config ---------------------------------------------------------------

struct DiskSpoof {
    std::string device;      // e.g. "\\.\PhysicalDrive0"
    std::string model;       // spoofed model (ASCII, fits IDENTIFY fields)
    std::string serial;      // spoofed serial
};

struct Config {
    // process
    std::string processName;   // target exe, e.g. "sarurn.exe"
    uint32_t    pid = 0;       // optional explicit pid

    // internal hook DLL
    bool hookDll = false;      // enable PolariaHook.dll injection
    std::string hookDllPath;   // path to PolariaHook.dll
    uint32_t volumeSerial = 0; // fake volume serial (0 = disabled)
    bool tpmHook = false;      // enable TPM tbs.dll hooks
    // SMBIOS
    bool smbios = true;
    std::string smbiosManufacturer = "INTEL";
    std::string smbiosProductName   = "Z790 GAMING X";
    std::string smbiosVersion       = "1.0";
    std::string smbiosSerial        = "TO BE FILLED BY O.E.M.";
    std::string smbiosAsset         = "To Be Filled By O.E.M.";
    std::string smbiosBoardSerial   = "TO BE FILLED BY O.E.M.";

    // disks
    bool disks = true;
    std::vector<DiskSpoof> diskList;  // empty => probe/auto

    // volumes (drive-letter serials)
    bool volumes = true;

    // network MAC
    bool network = true;
    std::vector<std::string> macList; // "AA:BB:CC:DD:EE:FF"; empty => auto

    // UEFI vars
    bool uefi = true;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> uefiVars; // name -> data

    // TPM
    bool tpm = true;

    // validation / build identity (measured from target at probe time)
    uint64_t targetImageSize = 0;   // 0 = skip check; Saturn stage2 = 0x2B71000
    uint64_t gffaImageSize   = 0;   // 0 = skip check; GFFA build = 0x5E1A000
    uint32_t gffaRenderTextRva = 0; // 0 = skip; Saturn = 0xCF180

    // behavior
    bool dryRun = false;            // log only, no writes
    bool probeOnly = false;         // measure and dump, then exit
    bool verbose = true;
};

// ---- logging --------------------------------------------------------------

void Log(const char* fmt, ...);
void LogWarn(const char* fmt, ...);
void LogErr(const char* fmt, ...);

// ---- memory (ReadProcessMemory wrapper) -----------------------------------

class RemoteProcess {
public:
    RemoteProcess() = default;
    ~RemoteProcess();
    RemoteProcess(const RemoteProcess&) = delete;
    RemoteProcess& operator=(const RemoteProcess&) = delete;

    bool OpenByName(const std::string& name);
    bool OpenByPid(uint32_t pid);
    void Close();

    bool IsOpen() const { return h_ != nullptr; }
    uint32_t Pid() const { return pid_; }
    void* Handle() const { return h_; }

    template <typename T>
    bool Read(uint64_t addr, T& out) const {
        size_t got = 0;
        return ReadRaw(addr, &out, sizeof(T), got) && got == sizeof(T);
    }

    template <typename T>
    bool Write(uint64_t addr, const T& v) {
        size_t wrote = 0;
        return WriteRaw(addr, &v, sizeof(T), wrote) && wrote == sizeof(T);
    }

    bool ReadRaw(uint64_t addr, void* buf, size_t len, size_t& got) const;
    bool WriteRaw(uint64_t addr, const void* buf, size_t len, size_t& wrote) const;

    // module lookup
    bool ModuleBase(const std::string& name, uint64_t& base, uint64_t& size) const;
    bool ModulePath(const std::string& name, std::wstring& path) const;

    // injection
    bool InjectDll(const std::wstring& dllPath) const;
    bool EjectDll() const;

private:
    void* h_ = nullptr;
    uint32_t pid_ = 0;
};

// ---- config load ----------------------------------------------------------

bool LoadConfig(const std::string& path, Config& out);
bool SaveProbe(const std::string& path, const Config& cfg);

// ---- probe (measure real hardware) ----------------------------------------

struct ProbeResult {
    std::string smbiosManufacturer, smbiosProductName, smbiosVersion,
                smbiosSerial, smbiosAsset, smbiosBoardSerial;
    struct Disk { std::string device, model, serial; };
    std::vector<Disk> disks;
    std::vector<std::string> macs;
    uint64_t targetImageSize = 0;
    uint64_t gffaImageSize = 0;
    uint32_t gffaRenderTextRva = 0;
};

bool RunProbe(ProbeResult& out);

// ---- spoofers -------------------------------------------------------------

bool SpoofSmbios(const Config& cfg, RemoteProcess& proc);
bool SpoofDisks(const Config& cfg);
bool SpoofVolumes(const Config& cfg);
bool SpoofNetwork(const Config& cfg);
bool SpoofUefi(const Config& cfg);
bool SpoofTpm(const Config& cfg, const RemoteProcess& proc);

// validate that target module identity matches config expectations
bool ValidateTarget(const Config& cfg, const RemoteProcess& proc);

// Find a manually-mapped PE (virtualized image) in the target whose
// OptionalHeader.SizeOfImage equals expectedSize. When expectedSize == 0, the
// first plausible manual PE in private memory is returned. Used both by probe
// and by build validation.
bool FindManualPe(const RemoteProcess& proc, uint64_t expectedSize,
                  uint64_t& peBase, uint64_t& peImageSize);

// Writes HookConfig to %TEMP%\polariahook.cfg (read by PolariaHook.dll on attach).
bool WriteHookConfig(const Config& cfg);

} // namespace polaria