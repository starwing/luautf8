# The Lua to build against, as pkg-config names it: make LUA=lua5.4
LUA = lua5.1

.PHONY: all clean

all: lua-utf8.so fuzz-valid fuzz-clean fuzz-invalid fuzz-normalize fuzz-grapheme

clean:
	rm -f lua-utf8.so fuzz-valid fuzz-clean fuzz-invalid fuzz-normalize fuzz-grapheme

lua-utf8.so: ../lutf8lib.c
	clang -g -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined -fPIC $$(pkg-config --cflags $(LUA)) ../lutf8lib.c -shared -o lua-utf8.so

fuzz-valid: fuzz-valid.c common.h
	clang -g -fsanitize=address,fuzzer,undefined -fno-sanitize-recover=undefined $$(pkg-config --cflags $(LUA)) fuzz-valid.c $$(pkg-config --libs $(LUA)) -lm -o fuzz-valid

fuzz-clean: fuzz-clean.c common.h
	clang -g -fsanitize=address,fuzzer,undefined -fno-sanitize-recover=undefined $$(pkg-config --cflags $(LUA)) fuzz-clean.c $$(pkg-config --libs $(LUA)) -lm -o fuzz-clean

fuzz-invalid: fuzz-invalid.c common.h
	clang -g -fsanitize=address,fuzzer,undefined -fno-sanitize-recover=undefined $$(pkg-config --cflags $(LUA)) fuzz-invalid.c $$(pkg-config --libs $(LUA)) -lm -o fuzz-invalid

fuzz-normalize: fuzz-normalize.c common.h icu-common.h
	clang -g -fsanitize=address,fuzzer,undefined -fno-sanitize-recover=undefined $$(pkg-config --cflags $(LUA)) fuzz-normalize.c $$(pkg-config --libs $(LUA)) -licuuc -lm -o fuzz-normalize

fuzz-grapheme: fuzz-grapheme.c common.h icu-common.h
	clang -g -fsanitize=address,fuzzer,undefined -fno-sanitize-recover=undefined $$(pkg-config --cflags $(LUA)) fuzz-grapheme.c $$(pkg-config --libs $(LUA)) -licuuc -lm -o fuzz-grapheme
