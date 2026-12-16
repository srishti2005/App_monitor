#include "aimonitor.h"
#include <stdio.h>
int main(void){void *p=aim_malloc(4096,"demo buffer");printf("allocs=%zu bytes=%zu\n",aim_outstanding_allocations(),aim_outstanding_bytes());aim_free(p);return 0;}
