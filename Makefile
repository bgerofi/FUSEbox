# Build fusebox, the C port of libFUSEbox, into build/.
#   make            dev build with the system cc (dynamic): build/fusebox
#   make static     static x86_64 musl binary via zig cc: build/fusebox-x86_64
#   make static-arm static aarch64 musl binary via zig cc (cross only;
#                   TODO: aarch64 support, every rung refuses there, see
#                   src/c/README.md)
#   make test       the Python suite against both implementations, then
#                   tests/c/cmp.sh (C and Python must behave alike) and
#                   tests/c/session.sh (C sessions) and
#                   tests/c/background.sh (background jobs of one-shot runs)
#                   and tests/c/rootrw.sh (FUSEBOX_FUSE=rootrw)
#                   and tests/c/idmap.sh (users in a root-run view; root
#                   only, skipped otherwise)
#                   and tests/c/writenative.sh (--write-native)
#   make clean      remove build/
# The Python package needs no build step; pip install . builds the wheel.
CC ?= cc
ZIG ?= zig
PYTHON ?= python3
CFLAGS ?= -O2 -g
WARN = -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wshadow \
       -Wstrict-prototypes -Wmissing-prototypes
LDLIBS = -lpthread -lm
B = build
SRCS = $(wildcard src/c/*.c)
HDRS = $(wildcard src/c/*.h)

all: $(B)/fusebox

$(B)/fusebox: $(SRCS) $(HDRS)
	@mkdir -p $(B)
	$(CC) $(WARN) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

static: $(B)/fusebox-x86_64

static-arm: $(B)/fusebox-aarch64

$(B)/fusebox-x86_64: $(SRCS) $(HDRS)
	@mkdir -p $(B)
	$(ZIG) cc -target x86_64-linux-musl -Os -s -static $(WARN) \
	    -o $@ $(SRCS) $(LDLIBS)

$(B)/fusebox-aarch64: $(SRCS) $(HDRS)
	@mkdir -p $(B)
	$(ZIG) cc -target aarch64-linux-musl -Os -s -static $(WARN) \
	    -o $@ $(SRCS) $(LDLIBS)

test: $(B)/fusebox
	PYTHONPATH=$(CURDIR)/src/python $(PYTHON) -m pytest -q tests/python
	FUSEBOX_BIN=$(CURDIR)/$(B)/fusebox PYTHONPATH=$(CURDIR)/src/python \
	    $(PYTHON) -m pytest -q tests/python
	FBX_C=$(CURDIR)/$(B)/fusebox sh tests/c/cmp.sh
	FBX_C=$(CURDIR)/$(B)/fusebox sh tests/c/session.sh
	FBX_C=$(CURDIR)/$(B)/fusebox sh tests/c/background.sh
	FBX_C=$(CURDIR)/$(B)/fusebox sh tests/c/rootrw.sh
	FBX_C=$(CURDIR)/$(B)/fusebox sh tests/c/idmap.sh
	FBX_C=$(CURDIR)/$(B)/fusebox sh tests/c/writenative.sh

clean:
	rm -rf $(B)

.PHONY: all static static-arm test clean
