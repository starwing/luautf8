#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#include "common.h"

lua_State *L;

/* Copy the n bytes at s to out, replacing each run of invalid bytes with
 * the rn bytes at r, as utf8.clean does, and return the length */
static size_t clean(const uint8_t *s, size_t n, const char *r, size_t rn, char *out)
{
	size_t len = 0;
	bool in_run = false;
	for (size_t i = 0; i < n;) {
		size_t k = 1; /* length of the character at i, if it is valid */
		while (k <= 4 && i + k <= n && !php_mbstring_check_utf8((const unsigned char*)s + i, k))
			k++;
		if (k <= 4 && i + k <= n) {
			memcpy(out + len, s + i, k);
			len += k;
			i += k;
			in_run = false;
		} else {
			if (!in_run) {
				memcpy(out + len, r, rn);
				len += rn;
			}
			i++;
			in_run = true;
		}
	}
	return len;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
	lua_getglobal(L, "utf8");
	lua_getfield(L, -1, "clean");

	/* The first byte gives the length of the replacement string, which
	 * follows it: 0 to 15 bytes, or no replacement argument for 0xFF */
	const char *repl = NULL;
	size_t repl_len = 0;
	if (Size > 0) {
		uint8_t k = *Data++;
		Size--;
		if (k != 0xFF) {
			repl_len = k % 16 < Size ? k % 16 : Size;
			repl = (const char*)Data;
			Data += repl_len;
			Size -= repl_len;
		}
	}

	const char *orig_data = (const char*)Data;
	size_t input_len = Size;
	lua_pushlstring(L, orig_data, input_len);
	if (repl)
		lua_pushlstring(L, repl, repl_len);

	/*
	printf("Input length = %zu\n", input_len);
	printf("Input = ");
	for (int i = 0; i < input_len; i++)
		printf("%02x", orig_data[i] & 0xFF);
	printf("\n");
	*/

	int err = lua_pcall(L, repl ? 2 : 1, 2, 0);
	/* printf("Err = %x\n", err); */

	/* utf8.clean raises exactly when the replacement is not valid UTF-8 */
	bool repl_valid = !repl || php_mbstring_check_utf8((const unsigned char*)repl, repl_len);
	assert(!err == repl_valid);
	if (err) {
		/*
		if (err == 2) {
			const char *errmsg = lua_tostring(L, -1);
			printf("Err message = %s\n", errmsg);
		}

		printf("Replacement length = %zu\n", repl_len);
		printf("Replacement = ");
		for (int i = 0; i < repl_len; i++)
			printf("%02x", repl[i] & 0xFF);
		printf("\n");
		*/

		assert(strstr(lua_tostring(L, -1), "replacement string must be valid UTF-8"));
	} else {
		assert(lua_isstring(L, -2));
		assert(lua_isboolean(L, -1));
		size_t output_len;
		const char *str = lua_tolstring(L, -2, &output_len);
		int was_clean = lua_toboolean(L, -1);

		/*
		printf("Output length = %zu\n", output_len);
		printf("Output = ");
		for (int i = 0; i < output_len; i++)
			printf("%02x", str[i] & 0xFF);
		printf("\n");
		*/

		assert(was_clean == php_mbstring_check_utf8((const unsigned char*)orig_data, input_len));
		assert(php_mbstring_check_utf8((const unsigned char*)str, output_len));

		if (!repl)
			repl = "\xEF\xBF\xBD", repl_len = 3; /* U+FFFD */
		char *expect = malloc(input_len * (repl_len + 1) + 1);
		size_t expect_len = clean(Data, input_len, repl, repl_len, expect);
		assert(output_len == expect_len && memcmp(str, expect, expect_len) == 0);
		free(expect);
	}

	lua_settop(L, 0); // clear Lua stack

	return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	L = luaL_newstate();
	luaL_openlibs(L);
	lua_getglobal(L, "require");
	lua_pushstring(L, "lua-utf8");
	lua_call(L, 1, 1);
	lua_setglobal(L, "utf8");
	return 0;
}
