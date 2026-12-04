/*
 * MinGW-w64 compatibility shim for picoquic/picotls.
 *
 * The upstream wincompat.h targets MSVC: it removes GCC's `__attribute__`
 * keyword (breaking the __CRT_INLINE and intrinsic definitions in the MinGW
 * headers) and turns `ssize_t` into a macro. This shim provides the same
 * Windows definitions the picoquic sources expect without damaging the C
 * runtime headers. It is force-included on MinGW cross builds and shadows
 * the vendored wincompat.h through the WINCOMPAT_H guard.
 */
#ifndef WINCOMPAT_H
#define WINCOMPAT_H

#define WIN32_LEAN_AND_MEAN

#include <stdint.h>
#include <sys/types.h>
#include <time.h>
#include <string.h>
#include <malloc.h>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#ifndef strcasecmp
#define strcasecmp _stricmp
#endif

#ifndef gettimeofday
#define gettimeofday wintimeofday
#endif

#ifdef __cplusplus
extern "C" {
#endif

int wintimeofday(struct timeval *tv, struct timezone *tz);

#ifdef __cplusplus
}
#endif

#endif /* WINCOMPAT_H */
