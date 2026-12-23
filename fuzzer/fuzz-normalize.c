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
#include "unicode/unorm2.h"
#include "icu-common.h"

lua_State *L;
UConverter *icu_converter;
const UNormalizer2 *norm;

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

static int32_t icu_from_uchar(UConverter *icu_converter, char **result, const UChar *buff_uchar, int32_t len_uchar)
{
	UErrorCode status = U_ZERO_ERROR;
	uint32_t len_result = ucnv_fromUChars(icu_converter, NULL, 0, buff_uchar, len_uchar, &status);
	if (U_FAILURE(status) && status != U_BUFFER_OVERFLOW_ERROR)
		assert(0);

	*result = (char *) malloc(len_result + 1);

	status = U_ZERO_ERROR;
	len_result = ucnv_fromUChars(icu_converter, *result, len_result + 1, buff_uchar, len_uchar, &status);
	if (U_FAILURE(status))
		assert(0);

	return len_result;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
	/*
	printf("Input (%zu): ", Size);
	for (unsigned int i = 0; i < Size; i++)
		printf("%02x ", Data[i]);
	printf("\n");
	*/

	/* We can only compare with the results from ICU if the entire string was valid UTF-8;
	 * ICU won't even allow us to check whether the string is NFC unless it's valid UTF-8 */
	bool valid_utf8 = php_mbstring_check_utf8((unsigned char*)Data, Size);

	bool compare = false; /* whether to compare with ICU */
	UChar *ubuff = NULL;
	int32_t usize = 0;

	if (valid_utf8) {
		usize = icu_to_uchar(icu_converter, &ubuff, (const char*)Data, Size);
		compare = icu_knows_all(ubuff, usize);
	}

	int was_nfc = 0;
	lua_getglobal(L, "utf8");
	lua_getfield(L, -1, "isnfc");
	lua_pushlstring(L, (const char*)Data, Size);
	int err = lua_pcall(L, 1, 1, 0);

	if (err) {
		/* utf8.isnfc raised an error */
		assert(!valid_utf8);
		assert(strstr(lua_tostring(L, -1), "string is not valid UTF-8"));
	} else {
		assert(lua_isboolean(L, -1));
		was_nfc = lua_toboolean(L, -1);

		/* If the string was not NFC, we cannot assume that the string is valid UTF-8,
		 * even if no error was raised... if utf8.isnfc notices that the string is not NFC,
		 * it will immediately return false and will not check whether the trailing portion
		 * is valid UTF-8 or not */
		assert(!was_nfc || valid_utf8);

		if (compare) {
			UErrorCode errcode = U_ZERO_ERROR;
			UBool was_actually_nfc = unorm2_isNormalized(norm, ubuff, usize, &errcode);
			assert(!U_FAILURE(errcode));

			/*
			printf("lua-utf8, is the input NFC? %s\n", was_nfc ? "yes" : "no");
			printf("ICU, is the input NFC?      %s\n", was_actually_nfc ? "yes" : "no");
			*/

			assert(was_nfc == was_actually_nfc);
		}
	}

	lua_getglobal(L, "utf8");
	lua_getfield(L, -1, "normalize_nfc");
	lua_pushlstring(L, (const char*)Data, Size);
	err = lua_pcall(L, 1, 2, 0);

	/* utf8.normalize_nfc raises on any invalid UTF-8 */
	assert(!err == valid_utf8);
	if (err) {
		assert(strstr(lua_tostring(L, -1), "string is not valid UTF-8"));
	} else {
		assert(lua_isboolean(L, -1));
		int was_already_nfc = lua_toboolean(L, -1);

		assert(lua_isstring(L, -2));
		size_t str_len;
		const char *str = lua_tolstring(L, -2, &str_len);

		/* The second result agrees with utf8.isnfc, and says whether
		 * the string came back unchanged */
		bool same = str_len == Size && memcmp(str, Data, Size) == 0;
		assert(was_already_nfc == was_nfc && was_nfc == same);

		if (compare) {
			UErrorCode errcode = U_ZERO_ERROR;
			uint32_t dest_size = 3 * usize; /* Maximum size which string could possibly expand to as NFC */
			UChar *dest = malloc(dest_size * sizeof(UChar));

			uint32_t dest_len = unorm2_normalize(norm, ubuff, usize, dest, dest_size, &errcode);
			assert(!U_FAILURE(errcode));

			/* Convert NFC codepoints to UTF-8 bytes */
			char *bytes = NULL;
			uint32_t byte_len = icu_from_uchar(icu_converter, &bytes, dest, dest_len);

			/*
			printf("lua-utf8 (%zu): ", str_len);
			for (unsigned int i = 0; i < str_len; i++)
				printf("%02x ", (uint8_t)str[i]);
			printf("\n");
			printf("ICU      (%u): ", byte_len);
			for (unsigned int i = 0; i < byte_len; i++)
				printf("%02x ", (uint8_t)bytes[i]);
			printf("\n");
			*/

			assert(byte_len == str_len);
			assert(memcmp(str, bytes, str_len) == 0);

			free(dest);
			free(bytes);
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
	norm = unorm2_getNFCInstance(&errcode);
	assert(!U_FAILURE(errcode));
	return 0;
}
