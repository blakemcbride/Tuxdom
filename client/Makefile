#
# tuxdom client
#
# Three artifacts with deliberately different dependency footprints:
#
#   libnss_tuxdom.so.2  -- libc ONLY.  It is dlopen'd into every process
#                                that resolves a user, including setuid ones.
#                                Adding a dependency here is a security change,
#                                not a build change.  See client/nss/.
#   pam_tuxdom.so      -- libpam only.
#   tuxdom-agent       -- free to link curl/openssl/jansson/argon2.
#   tuxdom             -- the join/leave/status command.
#
# The link-check target below enforces the NSS rule mechanically, because a
# rule that is only written down eventually gets broken.
#

CC      ?= gcc
PREFIX  ?= /usr
LIBDIR  ?= $(PREFIX)/lib64
SECDIR  ?= $(LIBDIR)/security
SBINDIR ?= $(PREFIX)/sbin
BINDIR  ?= $(PREFIX)/bin

BUILD   := build

WARN    := -Wall -Wextra -Wformat=2 -Wshadow -Wpointer-arith -Wcast-qual \
           -Wstrict-prototypes -Wmissing-prototypes -Wno-unused-parameter
HARDEN  := -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIC
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -D_GNU_SOURCE $(WARN) $(HARDEN)
LDHARD  := -Wl,-z,relro,-z,now -Wl,--as-needed

CURL_CFLAGS   := $(shell pkg-config --cflags libcurl 2>/dev/null)
CURL_LIBS     := $(shell pkg-config --libs libcurl 2>/dev/null || echo -lcurl)
SSL_CFLAGS    := $(shell pkg-config --cflags libcrypto 2>/dev/null)
SSL_LIBS      := $(shell pkg-config --libs libcrypto 2>/dev/null || echo -lcrypto)
JANSSON_CFLAGS:= $(shell pkg-config --cflags jansson 2>/dev/null)
JANSSON_LIBS  := $(shell pkg-config --libs jansson 2>/dev/null || echo -ljansson)
ARGON2_LIBS   := -largon2

COMMON_SRC := common/tux_proto.c
AGENT_SRC  := agent/tux_main.c agent/tux_util.c agent/tux_crypto.c agent/tux_http.c agent/tux_policy.c agent/tux_software.c agent/tux_inventory.c agent/tux_upgrade.c agent/tux_kerberos.c agent/tux_shares.c
CLI_SRC    := cli/tux_cli.c agent/tux_util.c agent/tux_crypto.c agent/tux_http.c agent/tux_policy.c agent/tux_software.c agent/tux_inventory.c agent/tux_upgrade.c agent/tux_kerberos.c agent/tux_shares.c
NSS_SRC    := nss/nss_tuxdom.c
PAM_SRC    := pam/pam_tuxdom.c

TARGETS := $(BUILD)/libnss_tuxdom.so.2 \
           $(BUILD)/pam_tuxdom.so \
           $(BUILD)/tuxdom-agent \
           $(BUILD)/tuxdom

.PHONY: all clean install link-check fuzz fuzz-run

all: $(TARGETS) link-check

$(BUILD):
	mkdir -p $(BUILD)

# --- NSS module: libc only -------------------------------------------------
# No -l flags at all.  If this line ever needs one, stop and reconsider.
$(BUILD)/libnss_tuxdom.so.2: $(NSS_SRC) $(COMMON_SRC) | $(BUILD)
	$(CC) $(CFLAGS) -shared -Wl,-soname,libnss_tuxdom.so.2 $(LDHARD) \
	      -o $@ $(NSS_SRC) $(COMMON_SRC)

# --- PAM module: libpam only ----------------------------------------------
$(BUILD)/pam_tuxdom.so: $(PAM_SRC) $(COMMON_SRC) | $(BUILD)
	$(CC) $(CFLAGS) -shared $(LDHARD) -o $@ $(PAM_SRC) $(COMMON_SRC) -lpam

# --- Agent -----------------------------------------------------------------
$(BUILD)/tuxdom-agent: $(AGENT_SRC) $(COMMON_SRC) | $(BUILD)
	$(CC) $(CFLAGS) $(CURL_CFLAGS) $(SSL_CFLAGS) $(JANSSON_CFLAGS) $(LDHARD) -pie \
	      -o $@ $(AGENT_SRC) $(COMMON_SRC) \
	      $(CURL_LIBS) $(SSL_LIBS) $(JANSSON_LIBS) $(ARGON2_LIBS)

# --- CLI -------------------------------------------------------------------
$(BUILD)/tuxdom: $(CLI_SRC) $(COMMON_SRC) | $(BUILD)
	$(CC) $(CFLAGS) $(CURL_CFLAGS) $(SSL_CFLAGS) $(JANSSON_CFLAGS) $(LDHARD) -pie \
	      -o $@ $(CLI_SRC) $(COMMON_SRC) \
	      $(CURL_LIBS) $(SSL_LIBS) $(JANSSON_LIBS) $(ARGON2_LIBS)

#
# Enforce the NSS dependency rule.  A module loaded into every setuid process on
# the system must pull in nothing but libc; this fails the build rather than
# letting a stray -l reach production.
#
link-check: $(BUILD)/libnss_tuxdom.so.2
	@needed=$$(objdump -p $< | awk '/NEEDED/ {print $$2}' | grep -v '^libc\.so' | grep -v '^ld-linux' || true); \
	if [ -n "$$needed" ]; then \
	    echo "ERROR: the NSS module links libraries other than libc:"; \
	    echo "$$needed" | sed 's/^/    /'; \
	    echo "See the comment at the top of client/nss/nss_tuxdom.c."; \
	    exit 1; \
	fi; \
	echo "link-check: NSS module depends on libc only -- OK"

install: all
	install -d $(DESTDIR)$(LIBDIR) $(DESTDIR)$(SECDIR) $(DESTDIR)$(SBINDIR) $(DESTDIR)$(BINDIR)
	install -m 0644 $(BUILD)/libnss_tuxdom.so.2 $(DESTDIR)$(LIBDIR)/
	install -m 0644 $(BUILD)/pam_tuxdom.so     $(DESTDIR)$(SECDIR)/
	install -m 0755 $(BUILD)/tuxdom-agent      $(DESTDIR)$(SBINDIR)/
	install -m 0755 $(BUILD)/tuxdom            $(DESTDIR)$(BINDIR)/
	install -d $(DESTDIR)/etc/sudoers.d $(DESTDIR)$(PREFIX)/libexec/tuxdom
	install -d $(DESTDIR)$(PREFIX)/lib/systemd/system $(DESTDIR)$(PREFIX)/lib/tmpfiles.d
	install -m 0440 packaging/50-tuxdom.sudoers $(DESTDIR)/etc/sudoers.d/50-tuxdom
	install -d $(DESTDIR)/etc/ssh/sshd_config.d
	install -m 0644 packaging/60-tuxdom-ssh.conf $(DESTDIR)/etc/ssh/sshd_config.d/60-tuxdom.conf
	# All three wiring scripts, on every system.  tuxdom-pam-wire dispatches on the
	# mechanism actually present, so one install works on both distributions and
	# "make install" needs no idea which one it is running on.  The unused
	# backend is a few KB of shell that nothing executes.
	install -m 0755 pam-wiring/tuxdom-pam-wire        $(DESTDIR)$(PREFIX)/libexec/tuxdom/tuxdom-pam-wire
	install -m 0755 pam-wiring/tuxdom-authselect      $(DESTDIR)$(PREFIX)/libexec/tuxdom/tuxdom-authselect
	install -m 0755 pam-wiring/tuxdom-pam-auth-update $(DESTDIR)$(PREFIX)/libexec/tuxdom/tuxdom-pam-auth-update
	# AppArmor local override, on systems that have AppArmor.  Harmless where
	# the profile it extends is absent or unenforced: the distribution profile
	# ends with "include if exists <local/unix-chkpwd>".
	install -d $(DESTDIR)/etc/apparmor.d/local
	install -m 0644 apparmor/unix-chkpwd $(DESTDIR)/etc/apparmor.d/local/unix-chkpwd
	# ExecStart is substituted rather than hardcoded: Fedora 42 merged /usr/sbin
	# into /usr/bin, and Debian keeps them separate, so the literal path in the
	# unit template is wrong on one of them whichever way it is written.
	sed 's|@SBINDIR@|$(SBINDIR)|' packaging/tuxdom-agent.service \
	    > $(DESTDIR)$(PREFIX)/lib/systemd/system/tuxdom-agent.service
	chmod 0644 $(DESTDIR)$(PREFIX)/lib/systemd/system/tuxdom-agent.service
	install -m 0644 packaging/tuxdom.tmpfiles $(DESTDIR)$(PREFIX)/lib/tmpfiles.d/tuxdom.conf
	@if [ -f ../docs/tuxdom.8 ]; then \
	    install -d $(DESTDIR)$(PREFIX)/share/man/man8; \
	    install -m 0644 ../docs/tuxdom.8 $(DESTDIR)$(PREFIX)/share/man/man8/; \
	fi

# --- fuzz target -----------------------------------------------------------
#
# The NSS module is risk #1 in IMPLEMENTATION-PLAN.md, and a fuzz target is one
# of the four named mitigations.  It is built with sanitizers because a fuzzer
# without one mostly proves the code does not segfault, which is the weakest
# thing it could prove: the defect that matters here is a write a few bytes past
# the caller's buffer, which does not crash.
#
# tux_call is replaced at link time, so the module under test is compiled exactly
# as it ships -- no test hooks in the shipping source.
#
# clang gives a coverage-guided libFuzzer build and is preferred; without it,
# the same target function is driven by a structure-aware standalone driver.

FUZZ_SRC   := ../tests/fuzz/nss-fuzz.c $(NSS_SRC) $(COMMON_SRC)
FUZZ_SAN   := -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
FUZZ_WRAP  := -Wl,--wrap=tux_call
HAVE_CLANG := $(shell command -v clang 2>/dev/null)

fuzz: $(BUILD)/nss-fuzz

ifdef HAVE_CLANG
$(BUILD)/nss-fuzz: $(FUZZ_SRC) | $(BUILD)
	clang -std=c11 -D_GNU_SOURCE $(FUZZ_SAN) -fsanitize=fuzzer \
	      $(FUZZ_SRC) -o $@ $(FUZZ_WRAP)
	@echo "built libFuzzer target (coverage-guided): $@"
else
$(BUILD)/nss-fuzz: $(FUZZ_SRC) | $(BUILD)
	$(CC) -std=c11 -D_GNU_SOURCE -DTUX_STANDALONE_FUZZ $(FUZZ_SAN) \
	      $(FUZZ_SRC) -o $@ $(FUZZ_WRAP)
	@echo "built standalone fuzz target: $@  (install clang for coverage-guided fuzzing)"
endif

# A short run, for "make check"-style use.  The long run is the one that counts;
# see tests/fuzz/README.md.
fuzz-run: $(BUILD)/nss-fuzz
ifdef HAVE_CLANG
	$(BUILD)/nss-fuzz -runs=2000000 -max_len=4096 ../tests/fuzz/corpus
else
	$(BUILD)/nss-fuzz -n 2000000 -corpus ../tests/fuzz/corpus
endif

clean:
	rm -rf $(BUILD)
