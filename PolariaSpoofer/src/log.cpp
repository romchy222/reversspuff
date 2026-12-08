#include "spoofer.h"

#include <windows.h>
#include <cstdarg>
#include <cstdio>

namespace polaria {

static void VLog(const char* level, const char* fmt, va_list ap) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[2048];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (n < 0) n = 0;
    printf("[%02u:%02u:%02u.%03u] [%s] %s\n",
           st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, level, buf);
    fflush(stdout);
}

void Log(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); VLog("i", fmt, ap); va_end(ap);
}
void LogWarn(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); VLog("w", fmt, ap); va_end(ap);
}
void LogErr(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); VLog("e", fmt, ap); va_end(ap);
}

} // namespace polaria