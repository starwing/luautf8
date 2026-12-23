#include <stdint.h>
#include <stdbool.h>
#include <assert.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#include "common.h"

lua_State *L;

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
	lua_getglobal(L, "utf8");
	lua_getfield(L, -1, "isvalid");
	lua_pushlstring(L, (const char*)Data, Size);
	lua_call(L, 1, 1);

	assert(lua_isboolean(L, -1));
	int was_valid = lua_toboolean(L, -1);
	if (was_valid) {
		assert(php_mbstring_check_utf8((const unsigned char*)Data, Size));
	} else {
		assert(!php_mbstring_check_utf8((const unsigned char*)Data, Size));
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
