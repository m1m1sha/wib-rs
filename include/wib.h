#ifndef WIB_H
#define WIB_H

#include <stddef.h>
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
/* Same singleton as wib_start; starting either mode again returns 183.
 * Pass up to 1024 pointers to nonempty, NUL-terminated UTF-8 interface names
 * (at most 1024 bytes each, excluding NUL). Inputs are copied during the call.
 * (NULL, 0) selects no interfaces. Invalid arguments return 87. */
WIB_API int32_t __cdecl wib_start_directed(const char *const *targets, size_t count);
/* Read a fresh UTF-8 JSON snapshot on each call. required must point to a
 * writable size_t separate from buffer. (NULL, 0) queries the size and returns
 * 0. On success or insufficient capacity (122), *required includes the NUL.
 * Retry with the new size on 122; buffer is untouched on all errors.
 * A NULL required or NULL buffer with nonzero capacity returns 87. */
WIB_API int32_t __cdecl wib_list_targets_json(char *buffer, size_t capacity, size_t *required);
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
