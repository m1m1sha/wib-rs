#ifndef WIB_H
#define WIB_H

#include <stdint.h>

/* Define WIB_USE_DLL for DLL import-library linking; leave unset for static linking. */
#if defined(WIB_USE_DLL) && defined(_WIN32)
#define WIB_API __declspec(dllimport)
#else
#define WIB_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define WIB_ABI_VERSION UINT32_C(1)
#define WIB_ERROR_ALREADY_EXISTS INT32_C(183)

/* Function return values are not obtained via GetLastError. */
WIB_API uint32_t __cdecl wib_abi_version(void);
/* 0 on success; otherwise a Windows error code. One instance per library image. */
WIB_API int32_t __cdecl wib_start(void);
/* 1 if active, 0 otherwise. Call stop even after an asynchronous failure. */
WIB_API int32_t __cdecl wib_is_running(void);
/* 0 on success or if already stopped; otherwise the worker's Windows error code. */
WIB_API int32_t __cdecl wib_stop(void);

/* Call stop before unloading the DLL. Never call these functions from DllMain. */
#ifdef __cplusplus
}
#endif

#undef WIB_API
#endif
