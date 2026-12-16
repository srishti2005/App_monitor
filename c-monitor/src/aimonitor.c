#define _CRT_SECURE_NO_WARNINGS
#include "aimonitor.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct AllocationNode {
    void *ptr;
    size_t size;
    uint64_t id;
    ULONGLONG allocated_at_ms;
    DWORD thread_id;
    char tag[120];
    struct AllocationNode *next;
} AllocationNode;

static AllocationNode *g_head = NULL;
static size_t g_count = 0, g_bytes = 0;
static uint64_t g_next_id = 1;
static SRWLOCK g_registry_lock = SRWLOCK_INIT;
static SRWLOCK g_log_lock = SRWLOCK_INIT;

static void safe_tag(char *out, size_t cap, const char *tag) {
    size_t i = 0;
    if (!cap) return;
    if (tag) {
        while (tag[i] && i + 1 < cap) {
            unsigned char ch = (unsigned char)tag[i];
            out[i] = (ch < 32 || ch == '"' || ch == '\\') ? '_' : (char)ch;
            ++i;
        }
    }
    out[i] = '\0';
}

static void emit(const char *event_name, uint64_t id, size_t bytes,
                 const char *tag, const char *status) {
    char tag_buf[120], line[768], path[MAX_PATH];
    int n;
    DWORD path_len;
    safe_tag(tag_buf, sizeof(tag_buf), tag);
    n = _snprintf_s(line, sizeof(line), _TRUNCATE,
        "{\"source\":\"allocator\",\"event\":\"%s\",\"pid\":%lu,"
        "\"thread_id\":%lu,\"timestamp_ms\":%llu,\"allocation_id\":%llu,"
        "\"bytes\":%zu,\"tag\":\"%s\",\"status\":\"%s\"}\n",
        event_name, (unsigned long)GetCurrentProcessId(),
        (unsigned long)GetCurrentThreadId(),
        (unsigned long long)GetTickCount64(),
        (unsigned long long)id, bytes, tag_buf, status ? status : "ok");
    if (n < 0) return;

    AcquireSRWLockExclusive(&g_log_lock);
    fwrite(line, 1, (size_t)n, stderr);
    fflush(stderr);

    /* Optional JSONL file sink for a separate Python process to consume. */
    path_len = GetEnvironmentVariableA("AIMONITOR_LOG", path, (DWORD)sizeof(path));
    if (path_len > 0 && path_len < sizeof(path)) {
        FILE *fp = NULL;
        if (fopen_s(&fp, path, "ab") == 0 && fp) {
            fwrite(line, 1, (size_t)n, fp);
            fflush(fp);
            fclose(fp);
        }
    }
    ReleaseSRWLockExclusive(&g_log_lock);
}

static AllocationNode *find_locked(void *ptr) {
    AllocationNode *p;
    for (p = g_head; p; p = p->next) if (p->ptr == ptr) return p;
    return NULL;
}

static int register_ptr(void *ptr, size_t size, const char *tag) {
    AllocationNode *node = (AllocationNode *)calloc(1, sizeof(*node));
    if (!node) {
        emit("TRACKING_FAILURE", 0, size, tag, "metadata_allocation_failed");
        return 0;
    }
    node->ptr = ptr;
    node->size = size;
    node->allocated_at_ms = GetTickCount64();
    node->thread_id = GetCurrentThreadId();
    safe_tag(node->tag, sizeof(node->tag), tag);

    AcquireSRWLockExclusive(&g_registry_lock);
    node->id = g_next_id++;
    node->next = g_head;
    g_head = node;
    ++g_count;
    g_bytes += size;
    ReleaseSRWLockExclusive(&g_registry_lock);

    emit("ALLOC", node->id, size, node->tag, "ok");
    return 1;
}

void *aim_malloc(size_t size, const char *tag) {
    void *ptr = malloc(size);
    if (!ptr) {
        emit("ALLOC_FAILED", 0, size, tag, "malloc_returned_null");
        return NULL;
    }
    register_ptr(ptr, size, tag);
    return ptr;
}

void *aim_calloc(size_t count, size_t size, const char *tag) {
    size_t total;
    void *ptr;
    if (size && count > SIZE_MAX / size) {
        emit("ALLOC_FAILED", 0, 0, tag, "size_overflow");
        return NULL;
    }
    total = count * size;
    ptr = calloc(count, size);
    if (!ptr) {
        emit("ALLOC_FAILED", 0, total, tag, "calloc_returned_null");
        return NULL;
    }
    register_ptr(ptr, total, tag);
    return ptr;
}

void *aim_realloc(void *ptr, size_t new_size, const char *tag) {
    AllocationNode *node;
    void *new_ptr;
    uint64_t id = 0;
    size_t old_size = 0;
    char old_tag[120];

    if (!ptr) return aim_malloc(new_size, tag);
    if (!new_size) {
        aim_free(ptr);
        return NULL;
    }
    safe_tag(old_tag, sizeof(old_tag), tag);

    /* Keep registry stable while realloc may change the pointer address. */
    AcquireSRWLockExclusive(&g_registry_lock);
    node = find_locked(ptr);
    new_ptr = realloc(ptr, new_size);
    if (!new_ptr) {
        if (node) id = node->id;
        ReleaseSRWLockExclusive(&g_registry_lock);
        emit("REALLOC_FAILED", id, new_size, tag, "original_allocation_preserved");
        return NULL;
    }

    if (node) {
        old_size = node->size;
        id = node->id;
        node->ptr = new_ptr;
        node->size = new_size;
        node->allocated_at_ms = GetTickCount64();
        node->thread_id = GetCurrentThreadId();
        safe_tag(node->tag, sizeof(node->tag), tag);
        g_bytes -= old_size;
        g_bytes += new_size;
    }
    ReleaseSRWLockExclusive(&g_registry_lock);

    if (node) emit("REALLOC", id, new_size, old_tag, "ok");
    else {
        register_ptr(new_ptr, new_size, tag);
        emit("REALLOC_UNTRACKED", 0, new_size, tag, "tracking_started");
    }
    return new_ptr;
}

void aim_free(void *ptr) {
    AllocationNode **cursor, *removed = NULL;
    if (!ptr) return;

    AcquireSRWLockExclusive(&g_registry_lock);
    cursor = &g_head;
    while (*cursor) {
        if ((*cursor)->ptr == ptr) {
            removed = *cursor;
            *cursor = removed->next;
            --g_count;
            g_bytes -= removed->size;
            break;
        }
        cursor = &(*cursor)->next;
    }
    ReleaseSRWLockExclusive(&g_registry_lock);

    if (removed) {
        emit("FREE", removed->id, removed->size, removed->tag, "ok");
        free(removed);
    } else {
        emit("FREE_UNTRACKED", 0, 0, "unknown", "pointer_not_in_registry");
    }
    free(ptr);
}

size_t aim_outstanding_allocations(void) {
    size_t result;
    AcquireSRWLockShared(&g_registry_lock);
    result = g_count;
    ReleaseSRWLockShared(&g_registry_lock);
    return result;
}

size_t aim_outstanding_bytes(void) {
    size_t result;
    AcquireSRWLockShared(&g_registry_lock);
    result = g_bytes;
    ReleaseSRWLockShared(&g_registry_lock);
    return result;
}

void aim_dump_outstanding(void) {
    AllocationNode *snapshot = NULL, **tail = &snapshot, *p;
    AcquireSRWLockShared(&g_registry_lock);
    for (p = g_head; p; p = p->next) {
        AllocationNode *copy = (AllocationNode *)calloc(1, sizeof(*copy));
        if (!copy) break;
        *copy = *p;
        copy->next = NULL;
        *tail = copy;
        tail = &copy->next;
    }
    ReleaseSRWLockShared(&g_registry_lock);

    while (snapshot) {
        AllocationNode *next = snapshot->next;
        emit("OUTSTANDING", snapshot->id, snapshot->size,
             snapshot->tag, "still_allocated");
        free(snapshot);
        snapshot = next;
    }
}
