#ifndef AIMONITOR_H
#define AIMONITOR_H
#include <stddef.h>

#ifdef AIMONITOR_EXPORTS
#define AIM_API __declspec(dllexport)
#else
#define AIM_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

AIM_API void *aim_malloc(size_t size, const char *tag);
AIM_API void *aim_calloc(size_t count, size_t size, const char *tag);
AIM_API void *aim_realloc(void *ptr, size_t size, const char *tag);
AIM_API void aim_free(void *ptr);
AIM_API size_t aim_outstanding_allocations(void);
AIM_API size_t aim_outstanding_bytes(void);
AIM_API void aim_dump_outstanding(void);

#ifdef __cplusplus
}
#endif
#endif
