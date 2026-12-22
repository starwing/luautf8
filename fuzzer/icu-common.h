#ifndef FUZZER_ICU_COMMON_H
#define FUZZER_ICU_COMMON_H

#include <stdbool.h>

#include "unicode/uchar.h"
#include "unicode/utf16.h"

/* The Unicode version that ../unidata.h is generated from */
#define UNIDATA_VERSION_MAJOR 17
#define UNIDATA_VERSION_MINOR 0

/* Whether ICU implements the same Unicode version as ../unidata.h */
static bool icu_same_unicode(void)
{
	UVersionInfo icu;
	u_getUnicodeVersion(icu);
	return icu[0] == UNIDATA_VERSION_MAJOR && icu[1] == UNIDATA_VERSION_MINOR;
}

/* Whether both Unicode versions have every character in the n UTF-16 code
 * units at u. Unicode's stability policy keeps the NFC form of assigned
 * characters fixed, so ICU's NFC can be compared with ours on such text
 * even when ICU implements another Unicode version. */
static bool icu_knows_all(const UChar *u, int32_t n)
{
	UVersionInfo age;
	if (icu_same_unicode())
		return true;

	for (int32_t i = 0; i < n;) {
		UChar32 c;
		U16_NEXT(u, i, n, c);
		u_charAge(c, age);
		if (!u_isdefined(c) || age[0] > UNIDATA_VERSION_MAJOR ||
		    (age[0] == UNIDATA_VERSION_MAJOR && age[1] > UNIDATA_VERSION_MINOR))
			return false;
	}
	return true;
}

#endif
