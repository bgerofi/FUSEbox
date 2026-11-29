# Build fusebox, the C port of libFUSEbox.
#   make            dev build with the system cc (dynamic)
#   make static     static x86_64 musl binary via zig cc
#   make static-arm static aarch64 musl binary via zig cc (cross only)
#   make test       smoke tests
CC ?= cc
ZIG ?= zig
CFLAGS ?= -O2 -g
WARN = -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wshadow \
       -Wstrict-prototypes -Wmissing-prototypes
LDLIBS = -lpthread -lm
SRCS = $(wildcard src/*.c)
HDRS = $(wildcard src/*.h)

all: fusebox

fusebox: $(SRCS) $(HDRS)
	$(CC) $(WARN) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

static: $(SRCS) $(HDRS)
	$(ZIG) cc -target x86_64-linux-musl -Os -s -static $(WARN) \
	    -o fusebox-x86_64 $(SRCS) $(LDLIBS)

static-arm: $(SRCS) $(HDRS)
	$(ZIG) cc -target aarch64-linux-musl -Os -s -static $(WARN) \
	    -o fusebox-aarch64 $(SRCS) $(LDLIBS)

test: fusebox
	FBX_C=$(CURDIR)/fusebox sh tests/cmp.sh

clean:
	rm -f fusebox fusebox-x86_64 fusebox-aarch64

.PHONY: all static static-arm test clean
