
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

typedef struct ProcState {
    DWORD pid;
    ULONGLONG cpu_100ns;
    ULONGLONG last_sample_ms;
    ULONGLONG last_seen_ms;
    int has_sample;
    struct ProcState *next;
} ProcState;

static ProcState *g_state = NULL;

static ULONGLONG filetime_value(FILETIME ft) {
    ULARGE_INTEGER value;
    value.LowPart = ft.dwLowDateTime;
    value.HighPart = ft.dwHighDateTime;
    return value.QuadPart;
}

static ProcState *find_state(DWORD pid) {
    for (ProcState *p = g_state; p; p = p->next) {
        if (p->pid == pid) return p;
    }
    return NULL;
}

static ProcState *ensure_state(DWORD pid, ULONGLONG now) {
    ProcState *state = find_state(pid);

    if (state) {
        state->last_seen_ms = now;
        return state;
    }

    state = (ProcState *)calloc(1, sizeof(ProcState));
    if (!state) return NULL;

    state->pid = pid;
    state->last_seen_ms = now;
    state->next = g_state;
    g_state = state;

    printf(
        "{\"source\":\"process\","
        "\"event\":\"PROCESS_START\","
        "\"pid\":%lu,"
        "\"timestamp_ms\":%llu}\n",
        (unsigned long)pid,
        (unsigned long long)now
    );

    fflush(stdout);
    return state;
}

/* Safely convert a Windows Unicode process name to UTF-8. */
static char *to_utf8(const wchar_t *wide) {
    if (!wide) return NULL;

    int required = WideCharToMultiByte(
        CP_UTF8, 0, wide, -1,
        NULL, 0, NULL, NULL
    );

    if (required <= 0) return NULL;

    char *buffer = (char *)malloc((size_t)required);
    if (!buffer) return NULL;

    if (!WideCharToMultiByte(
        CP_UTF8, 0, wide, -1,
        buffer, required, NULL, NULL
    )) {
        free(buffer);
        return NULL;
    }

    return buffer;
}

/* Write a JSON-safe UTF-8 string. */
static void print_json_string(const char *value) {
    putchar('"');

    if (value) {
        for (const unsigned char *p =
             (const unsigned char *)value; *p; ++p) {

            if (*p == '"' || *p == '\\') {
                putchar('\\');
                putchar(*p);
            }
            else if (*p < 32) {
                printf("\\u%04x", (unsigned int)*p);
            }
            else {
                putchar(*p);
            }
        }
    }

    putchar('"');
}

static void emit_process(
    DWORD pid,
    const wchar_t *exe,
    ULONGLONG now
) {
    ProcState *state = ensure_state(pid, now);
    if (!state) return;

    char *name = to_utf8(exe);

    HANDLE process = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION |
        PROCESS_VM_READ,
        FALSE,
        pid
    );

    if (!process) {
        free(name);
        return;
    }

    PROCESS_MEMORY_COUNTERS_EX memory;
    ZeroMemory(&memory, sizeof(memory));
    memory.cb = sizeof(memory);

    if (!GetProcessMemoryInfo(
        process,
        (PROCESS_MEMORY_COUNTERS *)&memory,
        sizeof(memory)
    )) {
        CloseHandle(process);
        free(name);
        return;
    }

    FILETIME creation, exit_time, kernel, user;
    ULONGLONG cpu = 0;

    if (GetProcessTimes(
        process,
        &creation,
        &exit_time,
        &kernel,
        &user
    )) {
        cpu = filetime_value(kernel) +
              filetime_value(user);
    }

    double cpu_percent = 0.0;

    if (state->has_sample &&
        now > state->last_sample_ms &&
        cpu >= state->cpu_100ns) {

        double cpu_seconds =
            (double)(cpu - state->cpu_100ns) / 10000000.0;

        double wall_seconds =
            (double)(now - state->last_sample_ms) / 1000.0;

        SYSTEM_INFO info;
        GetSystemInfo(&info);

        DWORD cores = info.dwNumberOfProcessors;
        if (cores == 0) cores = 1;

        cpu_percent =
            (cpu_seconds / wall_seconds) *
            100.0 / (double)cores;
    }

    state->cpu_100ns = cpu;
    state->last_sample_ms = now;
    state->has_sample = 1;

    printf(
        "{\"source\":\"process\","
        "\"event\":\"PROCESS_SAMPLE\","
        "\"pid\":%lu,"
        "\"name\":",
        (unsigned long)pid
    );

    print_json_string(name ? name : "unknown");

    printf(
        ",\"timestamp_ms\":%llu,"
        "\"working_set_bytes\":%llu,"
        "\"private_bytes\":%llu,"
        "\"cpu_percent\":%.2f}\n",
        (unsigned long long)now,
        (unsigned long long)memory.WorkingSetSize,
        (unsigned long long)memory.PrivateUsage,
        cpu_percent
    );

    fflush(stdout);

    CloseHandle(process);
    free(name);
}

static void remove_stale(ULONGLONG now) {
    ProcState **cursor = &g_state;

    while (*cursor) {
        if (now >= (*cursor)->last_seen_ms &&
            now - (*cursor)->last_seen_ms > 6000) {

            ProcState *old = *cursor;
            *cursor = old->next;

            printf(
                "{\"source\":\"process\","
                "\"event\":\"PROCESS_STOP\","
                "\"pid\":%lu,"
                "\"timestamp_ms\":%llu}\n",
                (unsigned long)old->pid,
                (unsigned long long)now
            );

            fflush(stdout);
            free(old);
        }
        else {
            cursor = &(*cursor)->next;
        }
    }
}

int wmain(int argc, wchar_t **argv) {
    DWORD interval = 2000;

    if (argc >= 3 &&
        wcscmp(argv[1], L"--interval-ms") == 0) {

        unsigned long parsed =
            wcstoul(argv[2], NULL, 10);

        if (parsed >= 250 && parsed <= 60000) {
            interval = (DWORD)parsed;
        }
    }

    printf(
        "{\"source\":\"collector\","
        "\"event\":\"COLLECTOR_STARTED\","
        "\"interval_ms\":%lu}\n",
        (unsigned long)interval
    );

    fflush(stdout);

    for (;;) {
        ULONGLONG now = GetTickCount64();

        HANDLE snapshot = CreateToolhelp32Snapshot(
            TH32CS_SNAPPROCESS,
            0
        );

        if (snapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W entry;
            ZeroMemory(&entry, sizeof(entry));
            entry.dwSize = sizeof(entry);

            if (Process32FirstW(snapshot, &entry)) {
                do {
                    emit_process(
                        entry.th32ProcessID,
                        entry.szExeFile,
                        now
                    );

                } while (Process32NextW(snapshot, &entry));
            }

            CloseHandle(snapshot);
        }

        remove_stale(now);
        Sleep(interval);
    }

    return 0;
}
