/* Compat shim for shrincs/ expecting trezor-crypto byte_order.h */
#ifndef PQBENCH_COMPAT_BYTE_ORDER_H
#define PQBENCH_COMPAT_BYTE_ORDER_H

#include <stdint.h>

#define REVERSE32(w, x) do { (x) = __builtin_bswap32((uint32_t)(w)); } while (0)
#define REVERSE64(w, x) do { (x) = __builtin_bswap64((uint64_t)(w)); } while (0)

#endif
