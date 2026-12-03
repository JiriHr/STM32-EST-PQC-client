#ifndef EST_MEMORY_H
#define EST_MEMORY_H

#include <stddef.h>

void est_memory_snapshot(size_t *heap_bytes, size_t *stack_bytes, size_t *gap_bytes);

#endif
