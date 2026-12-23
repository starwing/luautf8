#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#include "common.h"

lua_State *L;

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
	bool repl_valid = !repl || php_mbstring_check_utf8((unsigned char*)repl, repl_len);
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

		if (was_clean) {
			assert(input_len == output_len);
			assert(memcmp(orig_data, str, input_len) == 0);
		} else {
			assert(input_len != output_len || memcmp(orig_data, str, input_len) != 0);
		}
		assert(php_mbstring_check_utf8((unsigned char*)str, output_len));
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
