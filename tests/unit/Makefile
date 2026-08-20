#
# Unit tests for the C client.
#
# These were built by hand from the recipe in each file's header comment, which
# worked until there were four of them and one needed a linker flag.  The
# recipes are the same ones; they just live here now.
#
#   make            build them all
#   make check      build and run them all
#
# Two of these need more than a compiler and say so rather than failing
# obscurely: cache-test and policy-version-test write /var/lib/tuxdom and
# must run as root, and
# nss-harness dlopens the module and talks to a live agent socket, so it only
# means anything on a joined machine.  The other two are self-contained.
#

CC      ?= gcc
CFLAGS  := -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter -g -O1
SAN     := -fsanitize=address,undefined -fno-omit-frame-pointer

CLIENT  := ../../client
AGENT   := $(CLIENT)/agent

TESTS := b64-test cache-test policy-version-test nss-harness nss-initgroups-test

.PHONY: all check clean

all: $(TESTS)

b64-test: b64-test.c $(AGENT)/tux_crypto.c
	$(CC) $(CFLAGS) -o $@ $^ -I$(AGENT) -lcrypto -largon2

cache-test: cache-test.c $(AGENT)/tux_util.c $(AGENT)/tux_crypto.c $(AGENT)/tux_policy.c $(CLIENT)/common/tux_proto.c
	$(CC) $(CFLAGS) -o $@ $^ -I$(AGENT) -lcrypto -largon2 -ljansson -lcurl

policy-version-test: policy-version-test.c $(AGENT)/tux_util.c $(AGENT)/tux_crypto.c $(AGENT)/tux_policy.c $(CLIENT)/common/tux_proto.c
	$(CC) $(CFLAGS) -o $@ $^ -I$(AGENT) -lcrypto -largon2 -ljansson -lcurl

nss-harness: nss-harness.c
	$(CC) $(CFLAGS) -o $@ $^ -ldl

# The NSS module's transport is replaced at link time, so the module under test
# is compiled exactly as it ships.  Sanitizers are on because the defect class
# here is a few bytes past the caller's buffer, which does not crash on its own.
nss-initgroups-test: nss-initgroups-test.c $(CLIENT)/nss/nss_tuxdom.c $(CLIENT)/common/tux_proto.c
	$(CC) $(CFLAGS) $(SAN) -o $@ $^ -Wl,--wrap=tux_call

check: all
	@echo "== b64-test";             ./b64-test
	@echo "== nss-initgroups-test";  ./nss-initgroups-test
	@echo "== nss-harness"; \
	    if [ ! -f $(CLIENT)/build/libnss_tuxdom.so.2 ]; then \
	        echo "  (build the client first: make -C $(CLIENT))"; \
	    elif [ ! -S /run/tuxdom/nss.sock ]; then \
	        echo "  (skipped: needs a joined machine with the agent running --"; \
	        echo "   it dlopens the module and talks to the real socket)"; \
	    else ./nss-harness $(CLIENT)/build/libnss_tuxdom.so.2 mary; fi
	@echo "== cache-test"; \
	    if [ "$$(id -u)" -eq 0 ]; then ./cache-test; \
	    else echo "  (needs root: it writes /var/lib/tuxdom)"; fi
	@echo "== policy-version-test"; \
	    if [ "$$(id -u)" -eq 0 ]; then ./policy-version-test; \
	    else echo "  (needs root: it writes /var/lib/tuxdom)"; fi

clean:
	rm -f $(TESTS)
