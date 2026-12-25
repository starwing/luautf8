# The Lua to build against, as pkg-config names it: make LUA=lua5.4
LUA = lua5.1
# A clang with libFuzzer
CC = clang
# How long each harness runs for in make fuzz, in seconds
SECS = 60

HARNESSES = fuzz-valid fuzz-clean fuzz-invalid fuzz-normalize fuzz-grapheme
SANITIZE = -fsanitize=address,undefined -fno-sanitize-recover=undefined
LUA_CFLAGS = $$(pkg-config --cflags $(LUA))
LUA_LIBS = $$(pkg-config --libs $(LUA)) $(LIBM)
ICU_FLAGS = $$(pkg-config --cflags --libs icu-uc)

# The module takes the Lua API from the harness that loads it
ifeq ($(shell uname),Darwin)
MODULE_FLAGS = -bundle -undefined dynamic_lookup
# Homebrew's clang looks for the SDK its bottle was built against, which need
# not be installed
SDK_FLAGS = -isysroot $(shell xcrun --show-sdk-path)
# Apple's clang has no libFuzzer, and Homebrew keeps icu4c out of pkg-config's
# search path
ifneq ($(shell command -v brew),)
CC = $(shell brew --prefix llvm)/bin/clang
LUA = lua
export PKG_CONFIG_PATH := $(shell brew --prefix icu4c)/lib/pkgconfig:$(PKG_CONFIG_PATH)
endif
else
MODULE_FLAGS = -shared
LIBM = -lm
endif

.PHONY: all clean fuzz

all: lua-utf8.so $(HARNESSES)

clean:
	rm -f lua-utf8.so $(HARNESSES)

# Each harness in turn, keeping what it finds in corpus/<harness> for the
# next run; stops at the first failure
fuzz: all
	@for h in $(HARNESSES); do \
		mkdir -p corpus/$$h && ./$$h -max_total_time=$(SECS) corpus/$$h || exit 1; \
	done

lua-utf8.so: ../lutf8lib.c
	$(CC) -g $(SDK_FLAGS) -fsanitize=fuzzer-no-link $(SANITIZE) -fPIC $(LUA_CFLAGS) ../lutf8lib.c $(MODULE_FLAGS) -o lua-utf8.so

fuzz-valid: fuzz-valid.c common.h
	$(CC) -g $(SDK_FLAGS) -fsanitize=fuzzer $(SANITIZE) $(LUA_CFLAGS) fuzz-valid.c $(LUA_LIBS) -o fuzz-valid

fuzz-clean: fuzz-clean.c common.h
	$(CC) -g $(SDK_FLAGS) -fsanitize=fuzzer $(SANITIZE) $(LUA_CFLAGS) fuzz-clean.c $(LUA_LIBS) -o fuzz-clean

fuzz-invalid: fuzz-invalid.c common.h
	$(CC) -g $(SDK_FLAGS) -fsanitize=fuzzer $(SANITIZE) $(LUA_CFLAGS) fuzz-invalid.c $(LUA_LIBS) -o fuzz-invalid

fuzz-normalize: fuzz-normalize.c common.h icu-common.h
	$(CC) -g $(SDK_FLAGS) -fsanitize=fuzzer $(SANITIZE) $(LUA_CFLAGS) fuzz-normalize.c $(LUA_LIBS) $(ICU_FLAGS) -o fuzz-normalize

fuzz-grapheme: fuzz-grapheme.c common.h icu-common.h
	$(CC) -g $(SDK_FLAGS) -fsanitize=fuzzer $(SANITIZE) $(LUA_CFLAGS) fuzz-grapheme.c $(LUA_LIBS) $(ICU_FLAGS) -o fuzz-grapheme
