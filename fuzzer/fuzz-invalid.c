#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <math.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#include "common.h"

lua_State *L;

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
	lua_getglobal(L, "utf8");
	lua_getfield(L, -1, "invalidoffset");

	/* The first byte says how many of the next bytes, from 0 to 8,
	 * give the offset as a signed little-endian number */
	lua_Integer offset = 0;
	if (Size > 0) {
		size_t n = *Data++ % 9;
		Size--;
		if (n > Size)
			n = Size;
		uint64_t v = 0;
		for (size_t k = 0; k < n; k++)
			v |= (uint64_t)Data[k] << (8 * k);
		if (n > 0 && n < 8 && (v >> (8 * n - 1)) & 1)
			v |= ~(uint64_t)0 << (8 * n); /* sign-extend */
		offset = (lua_Integer)v;
		Data += n;
		Size -= n;
	}

	lua_pushlstring(L, (const char*)Data, Size);
	lua_pushinteger(L, offset);

	/*
	const char *dbg = lua_tostring(L, -2);
	printf("Input length = %zu\n", Size);
	printf("Input = ");
	for (int i = 0; i < Size; i++)
		printf("%02x", Data[i] & 0xFF);
	printf("\n");
	printf("Offset = %lld\n", (long long)offset);
	*/

	lua_call(L, 2, 1);

	assert(lua_isnumber(L, -1) || lua_isnil(L, -1));

	/* Convert offset into a position from 1 to Size + 1
	 * (offset is 1-based, not 0-based) */
	size_t pos;
	if (offset < 0)
		pos = offset < -(lua_Integer)Size ? 1 : (lua_Integer)Size + offset + 1;
	else if (offset == 0)
		pos = 1;
	else
		pos = offset > (lua_Integer)Size ? Size + 1 : (size_t)offset;

	if (lua_isnumber(L, -1)) {
		double retval = lua_tonumber(L, -1);
		/* printf("Retval = %d\n", (int)retval); */
		assert(floor(retval) == ceil(retval)); /* Although 'double', it's actually an integer */
		assert(retval >= pos);
		assert(retval > 0);
		assert(retval <= Size);
		size_t r = retval;
		assert(!php_mbstring_check_utf8((const unsigned char*)Data + r - 1, Size - r + 1));
		/* r is the first invalid sequence: the bytes before it are valid,
		 * and no character starts at r */
		assert(php_mbstring_check_utf8((const unsigned char*)Data + pos - 1, r - pos));
		for (size_t n = 1; n <= 4 && r - 1 + n <= Size; n++)
			assert(!php_mbstring_check_utf8((const unsigned char*)Data + r - 1, n));
	} else {
		assert(php_mbstring_check_utf8((const unsigned char*)Data + pos - 1, Size - pos + 1));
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
