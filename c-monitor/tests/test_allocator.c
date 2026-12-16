
#include "aimonitor.h"
#undef NDEBUG /* Release builds would otherwise strip every assert */
#include <assert.h>
#include <stdio.h>

int main(int argc, char **argv) {
    (void)argv;
    void *a = aim_malloc(128, "test:malloc");
    assert(a != NULL);
    assert(aim_outstanding_allocations() == 1);
    assert(aim_outstanding_bytes() == 128);

    void *b = aim_calloc(4, 32, "test:calloc");
    assert(b != NULL);
    assert(aim_outstanding_allocations() == 2);
    assert(aim_outstanding_bytes() == 256);

    a = aim_realloc(a, 256, "test:realloc");
    assert(a != NULL);
    assert(aim_outstanding_allocations() == 2);
    assert(aim_outstanding_bytes() == 384);

    void *c = aim_malloc(2048, "test:intentional-outstanding");
    assert(c != NULL);
    assert(aim_outstanding_allocations() == 3);
    assert(aim_outstanding_bytes() == 2432);

    /* Emit an outstanding allocation snapshot. */
    aim_dump_outstanding();

    printf("\n=== LIVE ALLOCATION TEST ===\n");
    printf("PID: Check the allocation events.\n");
    printf("Outstanding allocations: %zu\n",
           aim_outstanding_allocations());
    printf("Outstanding bytes: %zu\n",
           aim_outstanding_bytes());
    printf("Expected: 3 allocations, 2432 bytes.\n");

    printf("\nKeep this process running while you query /allocations.\n");
    printf("With --hold, press ENTER to free and exit.\n");
    fflush(stdout);

    if (argc > 1) getchar(); /* run with --hold to pause */

    aim_free(a);
    aim_free(b);
    aim_free(c);

    assert(aim_outstanding_allocations() == 0);
    assert(aim_outstanding_bytes() == 0);

    puts("All allocations freed. Allocator tests passed.");
    return 0;
}