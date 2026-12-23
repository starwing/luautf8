#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#include "common.h"

#include "unicode/ucnv.h"
#include "unicode/ubrk.h"
#include "icu-common.h"

lua_State *L;
UConverter *icu_converter;
UBreakIterator *bi;

/* From PHP codebase */
const unsigned char mblen_table_utf8[] = {
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	4, 4, 4, 4, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
};

const size_t utf16_code_unit_len(const unsigned char *s, size_t byte_len) {
	const unsigned char *e = s + byte_len;
	size_t result = 0;
	while (s < e) {
		unsigned char c = *s;
		s += mblen_table_utf8[c];
		result++;
		if (c >= 0xF0 && c <= 0xF4)
			result++; /* 4-byte UTF-8 characters will take 2 UTF-16 code units */
	}
	return result;
}

static bool is_cont(uint8_t c)
{
	return (c & 0xC0) == 0x80;
}

/* Adapted from source code for PostgreSQL ICU extension */
static int32_t icu_to_uchar(UConverter *icu_converter, UChar **buff_uchar, const char *buff, int32_t nbytes)
{
	UErrorCode status = U_ZERO_ERROR;
	int32_t len_uchar = ucnv_toUChars(icu_converter, NULL, 0, buff, nbytes, &status);
	if (U_FAILURE(status) && status != U_BUFFER_OVERFLOW_ERROR) {
		printf("Error from ucnv_toUChars: %s\n", u_errorName(status));
		assert(0);
	}

	*buff_uchar = (UChar *) malloc((len_uchar + 1) * sizeof(**buff_uchar));

	status = U_ZERO_ERROR;
	len_uchar = ucnv_toUChars(icu_converter, *buff_uchar, len_uchar + 1,buff, nbytes, &status);
	if (U_FAILURE(status)) {
		printf("Error from ucnv_toUChars: %s\n", u_errorName(status));
		assert(0);
	}

	return len_uchar;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
	/* The first two bytes give i and j, from -128 to 127 */
	int i = 1, j = -1;
	if (Size >= 2) {
		i = (int8_t)*Data++;
		j = (int8_t)*Data++;
		Size -= 2;
	}

	/*
	printf("(%zu): ", Size);
	for (unsigned int i = 0; i < Size; i++)
		printf("%02x ", Data[i]);
	printf("\n");
	*/

	/* Resolve i and j as grapheme_indices does. It raises at once if
	 * they are out of bounds, or if a non-empty range splits a character */
	int from = i >= 0 ? i : (-i > (int)Size ? 0 : (int)Size + i + 1);
	int to = j >= 0 ? j : (-j > (int)Size ? 0 : (int)Size + j + 1);
	bool bad_range = from < 1 || to > (int)Size || (from <= to &&
		(is_cont(Data[from - 1]) || (to < (int)Size && is_cont(Data[to]))));

	lua_getglobal(L, "utf8");
	lua_getfield(L, -1, "grapheme_indices");
	lua_pushlstring(L, (const char*)Data, Size);
	lua_pushinteger(L, i);
	lua_pushinteger(L, j);
	int err = lua_pcall(L, 3, 1, 0);
	assert(!err == !bad_range);

	/* The clusters cover the n bytes at s */
	const uint8_t *s = err ? Data : Data + from - 1;
	int n = err || from > to ? 0 : to - from + 1;

	/* We can only compare with the results from ICU if the range was valid UTF-8;
	 * ICU needs to convert the entire string to codepoints before operationg on it,
	 * and it can only do that if it's valid UTF-8 */
	bool valid_utf8 = php_mbstring_check_utf8((unsigned char*)s, n);

	bool compare = false; /* whether to compare with ICU */
	UChar *ubuff = NULL;
	int32_t usize = 0;
	int32_t p = 0;
	int32_t u = 0; /* UTF-16 offset of byte offset b in the range */
	int b = s - Data; /* end of the last cluster */

	if (!err && valid_utf8) {
		UErrorCode errcode = U_ZERO_ERROR;
		usize = icu_to_uchar(icu_converter, &ubuff, (const char*)s, n);
		compare = icu_same_unicode();
		errcode = U_ZERO_ERROR;

		/*
		printf("UTF-16 code units from ICU: (%d): ", usize);
		for (unsigned int i = 0; i < usize; i++)
			printf("%04x ", ubuff[i]);
		printf("\n");
		*/

		ubrk_setText(bi, ubuff, usize, &errcode);
		if (U_FAILURE(errcode)) {
			printf("Error from ubrk_setText: %s\n", u_errorName(errcode));
			assert(0);
		}
		p = ubrk_first(bi);
	}

	while (!err) {
		lua_pushvalue(L, -1); // duplicate iterator (on top of stack)
		int err = lua_pcall(L, 0, 2, 0);
		if (err) {
			assert(!valid_utf8);
			break;
		}

		if (lua_isnil(L, -1)) {
			/* Finished iteration */
			assert(b == s - Data + n);
			if (compare) {
				p = ubrk_next(bi);
				assert(p == UBRK_DONE);
			}
			break;
		} else {
			assert(lua_isnumber(L, -1));
			assert(lua_isnumber(L, -2));
			int start = lua_tonumber(L, -2);
			int end = lua_tonumber(L, -1);
			lua_pop(L, 2);
			/* Each cluster starts where the last one ended */
			assert(start == b + 1 && start <= end && end <= s - Data + n);
			if (compare) {
				/* start and end are byte offsets, p is a UTF-16 offset */
				assert(p == u);
				p = ubrk_next(bi);
				u += utf16_code_unit_len(Data + b, end - b);
				assert(p != UBRK_DONE);
				assert(p == u);
			}
			b = end;
		}
	}

	lua_settop(L, 0); // clear Lua stack

	free(ubuff);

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

	UErrorCode errcode = U_ZERO_ERROR;
	icu_converter = ucnv_open("utf8", &errcode);
	if (U_FAILURE(errcode)) {
		printf("Error from ucnv_open: %s\n", u_errorName(errcode));
		assert(0);
	}
	bi = ubrk_open(UBRK_CHARACTER, 0, NULL, 0, &errcode);
	if (U_FAILURE(errcode)) {
		printf("Error from ubrk_open: %s\n", u_errorName(errcode));
		assert(0);
	}

	/* Grapheme break rules change between Unicode versions */
	if (!icu_same_unicode())
		fprintf(stderr, "ICU does not implement Unicode %d.%d, so it is not compared\n",
			UNIDATA_VERSION_MAJOR, UNIDATA_VERSION_MINOR);
	return 0;
}
