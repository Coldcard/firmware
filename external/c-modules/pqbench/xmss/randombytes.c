#include "randombytes.h"
#include "../pq_hash.h"

void randombytes(unsigned char *x, unsigned long long xlen) {
    pq_random_bytes(x, (size_t)xlen);
}
