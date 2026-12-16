/* Compat shim for shrincs/ expecting trezor-crypto rand.h */
#ifndef PQBENCH_COMPAT_RAND_H
#define PQBENCH_COMPAT_RAND_H

#include "../pq_hash.h"

#define random_buffer(buf, len) pq_random_bytes((buf), (len))

#endif
