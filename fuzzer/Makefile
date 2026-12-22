.PHONY: all clean

all: lua-utf8.so fuzz-valid fuzz-clean fuzz-invalid fuzz-normalize fuzz-grapheme

clean:
	rm -f lua-utf8.so fuzz-valid fuzz-clean fuzz-invalid fuzz-normalize fuzz-grapheme

lua-utf8.so: ../lutf8lib.c
	clang -g -fsanitize=fuzzer-no-link,address,undefined -fPIC $$(pkg-config --cflags lua5.1) ../lutf8lib.c -shared -o lua-utf8.so

fuzz-valid: fuzz-valid.c
	clang -g -fsanitize=address,fuzzer,undefined -I/usr/include/lua5.1 fuzz-valid.c -llua5.1 -lm -o fuzz-valid

fuzz-clean: fuzz-clean.c
	clang -g -fsanitize=address,fuzzer,undefined -I/usr/include/lua5.1 fuzz-clean.c -llua5.1 -lm -o fuzz-clean

fuzz-invalid: fuzz-invalid.c
	clang -g -fsanitize=address,fuzzer,undefined -I/usr/include/lua5.1 fuzz-invalid.c -llua5.1 -lm -o fuzz-invalid

fuzz-normalize: fuzz-normalize.c
	clang -g -fsanitize=address,fuzzer,undefined -I/usr/include/lua5.1 fuzz-normalize.c -llua5.1 -licuuc -lm -o fuzz-normalize

fuzz-grapheme: fuzz-grapheme.c
	clang -g -fsanitize=address,fuzzer,undefined -I/usr/include/lua5.1 fuzz-grapheme.c -llua5.1 -licuuc -lm -o fuzz-grapheme
