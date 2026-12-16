# Post-Quantum hash-based signature benchmark C module (STM32 + Unix)
# Gate behind DEBUG_BUILD=1 (STM32), DEBUG=1 (Unix simulator), or explicit PQBENCH_ENABLED=1.
# Release STM32 builds (DEBUG_BUILD=0) exclude this module completely (zero flash/API impact).
PQBENCH_ENABLED ?= $(if $(filter 1,$(DEBUG_BUILD) $(DEBUG)),1,0)

ifeq ($(PQBENCH_ENABLED),1)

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

CFLAGS_USERMOD += -DMODULE_PQBENCH_ENABLED=1 -I$(PQBENCH_DIR) -I$(PQBENCH_DIR)/compat -I$(PQBENCH_NGU_INC)

# Relax pedantic warnings on upstream PQ reference implementations only.
# Deferred (=) evaluation so $(CC) reflects overrides set after py.mk (e.g. CC=clang on macOS).
PQBENCH_IS_CLANG = $(findstring clang,$(CC))$(shell $(CC) --version 2>&1 | grep -qi clang && echo clang)
PQBENCH_WARN_FLAGS = -Wno-unused-function -Wno-unused-parameter \
	-Wno-sign-compare -Wno-type-limits -Wno-unused-variable \
	-Wno-missing-field-initializers -O2 \
	$(if $(PQBENCH_IS_CLANG),,-Wno-maybe-uninitialized)
$(BUILD)/pqbench/%.o: CFLAGS_USERMOD += $(PQBENCH_WARN_FLAGS)

endif
