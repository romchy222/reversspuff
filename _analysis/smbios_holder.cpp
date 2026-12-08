// читает SMBIOS через GetSystemFirmwareTable и держит буфер в памяти
#include <windows.h>
#include <cstdio>
int main() {
    DWORD sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (!sz) { printf("size=0 err=%lu\n", GetLastError()); return 1; }
    BYTE* buf = (BYTE*)VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return 2;
    DWORD got = GetSystemFirmwareTable('RSMB', 0, buf, sz);
    printf("pid=%lu size=%lu got=%lu buf=%p\n", GetCurrentProcessId(), sz, got, buf);
    fflush(stdout);
    // держим буфер, пока не убьют
    for (int i = 0; i < 600; i++) Sleep(1000);
    return 0;
}