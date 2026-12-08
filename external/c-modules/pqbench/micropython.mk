# Post-Quantum hash-based signature benchmark C module (STM32 + Unix)
PQBENCH_DIR := $(USERMOD_DIR)
PQBENCH_NGU_INC := $(realpath $(USERMOD_DIR)/../../libngu/ngu)

PQBENCH_SRC = \
	pq_hash.c \
	modpqbench.c \
	shrincs_l.c \
	shrincs_b.c \
	slh_dsa/sha2_256.c \
	slh_dsa/sha2_512.c \
	slh_dsa/slh_dsa.c \
	slh_dsa/slh_sha2.c \
	xmss/fips202.c \
	xmss/hash.c \
	xmss/hash_address.c \
	xmss/params.c \
	xmss/randombytes.c \
	xmss/utils.c \
	xmss/wots.c \
	xmss/xmss.c \
	xmss/xmss_commons.c \
	xmss/xmss_core.c

SRC_USERMOD += $(addprefix $(PQBENCH_DIR)/, $(PQBENCH_SRC))

CFLAGS_USERMOD += -I$(PQBENCH_DIR) -I$(PQBENCH_DIR)/compat -I$(PQBENCH_NGU_INC)

# Relax pedantic warnings on upstream PQ reference implementations only
$(BUILD)/pqbench/%.o: CFLAGS_USERMOD += -Wno-unused-function -Wno-unused-parameter \
	-Wno-sign-compare -Wno-type-limits -Wno-unused-variable -Wno-maybe-uninitialized \
	-Wno-missing-field-initializers -O2
