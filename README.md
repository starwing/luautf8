# UTF-8 module for Lua 5.x

[![CI](https://github.com/starwing/luautf8/actions/workflows/test.yml/badge.svg?branch=master)](https://github.com/starwing/luautf8/actions/workflows/test.yml)[![Coverage Status](https://coveralls.io/repos/github/starwing/luautf8/badge.svg?branch=master)](https://coveralls.io/github/starwing/luautf8?branch=master)

This module adds UTF-8 support to Lua.

It uses data extracted from the
[Unicode Character Database](http://www.unicode.org/reports/tr44/),
and is tested on Lua 5.1 through 5.5 and LuaJIT (see the CI matrix).

`parseucd.lua` is a pure Lua script that generates `unidata.h` to support
character conversion and category checking.

It is compatible with Lua's own string module and passes all
string and pattern matching tests in the Lua test suite[2].

It also adds some useful routines for UTF-8 features, such as:
- A convenient interface to escape Unicode sequences in strings
- String insert/remove operations, since UTF-8 substring extraction may be expensive
- Unicode width calculation, useful when implementing e.g. console emulators
- A useful interface to translate between Unicode character positions and byte offsets
- Checking UTF-8 strings for validity and removing invalid byte sequences
- Converting Unicode strings to Normal Form C

Note that to avoid conflict with Lua 5.3+'s built-in library `utf8`,
this library produces a file like `lua-utf8.dll` or `lua-utf8.so`, so use
it like this:

```lua
local utf8 = require 'lua-utf8'
```

in your code :-(

[2]: http://www.lua.org/tests/5.2/


## LuaRocks Installation

`luarocks install luautf8`

## Usage

Many routines are the same as Lua's string module:
- `utf8.byte`
- `utf8.char`
- `utf8.find`
- `utf8.gmatch`
- `utf8.gsub`
- `utf8.lower`
- `utf8.match`
- `utf8.reverse`
- `utf8.sub`
- `utf8.upper`

The documentation of these functions can be found in the Lua manual[3].
As in Lua 5.4, `utf8.gmatch` accepts an optional `init` argument.

Positions in these functions count characters, not bytes: the `i` and `j`
of `utf8.sub`, the `init` of `utf8.find`, `utf8.match` and `utf8.gmatch`,
the positions `utf8.find` returns, and position captures `()`. For example,
`utf8.find("中国abc", "abc")` returns 3 and 5. A plain search (`plain`
true, or a pattern with no special characters) reports only matches of whole
characters, so `utf8.find("你好", "\189")` returns nil.

Pattern classes use Unicode properties instead of the C locale: for
example, `%a` matches `"中"`, `%d` matches any decimal digit such as
`"\u{660}"`, and `%s` matches U+00A0. There is one extra class, `%t`, which
matches combining marks such as U+0301 (`%T` matches everything else).

Note: `utf8.len` and `utf8.reverse` also accept an optional trailing `lax`
boolean (an extension for `utf8.reverse`): when true, invalid UTF-8 sequences
are processed leniently instead of raising an error. For `utf8.reverse`, `lax`
also changes the result for valid input: without it, combining and spacing
marks stay after the character they follow (`utf8.reverse("e\u{301}x")` gives
`"xe\u{301}"`); with it, each code point is reversed on its own. Other
grapheme clusters, such as flags and emoji ZWJ sequences, are reversed code
point by code point in both modes.

[3]: https://www.lua.org/manual/5.5/manual.html#6.5


Some routines in the string module don't need Unicode support:
- `string.dump`
- `string.format`
- `string.pack`
- `string.packsize`
- `string.rep`
- `string.unpack`

They are NOT in the `lua-utf8` module. `utf8.len` counts characters, so use
`#s` or `string.len` for the length in bytes.

Some routines are for compatibility with Lua's basic UTF-8 support library:
- `utf8.codepoint`
- `utf8.codes`
- `utf8.len`
- `utf8.offset`

See the Lua manual[4] for usage. They behave as in Lua 5.5, also when the
module is built for an older Lua; for example, `utf8.offset` also returns the
byte position where the character ends. The one exception is that with `lax`,
`utf8.len` also counts malformed sequences instead of failing on them.

[4]: https://www.lua.org/manual/5.5/manual.html#6.6

`utf8.codepoint` and `utf8.codes` also accept Lua's optional `lax` boolean
argument: when true, encoded surrogates and code points above U+10FFFF are
returned instead of raising an error. As in Lua, malformed byte sequences
raise an error even when `lax` is true.

`utf8.byte` and `utf8.char` work on code points rather than bytes: `i` and
`j` of `utf8.byte` are character positions, it returns the code points of
those characters, and it raises an error on invalid UTF-8. Like
`utf8.codepoint`, `utf8.byte` accepts an optional trailing `lax` boolean
(`utf8.byte(s, i, j, lax)`). `utf8.char` accepts code points from 0 to
0x7FFFFFFF, as in Lua.

`utf8.charpattern` is the same as in Lua 5.4: a pattern that matches
exactly one UTF-8 byte sequence, for use with the `string` functions, as in
`string.gmatch(s, utf8.charpattern)`. The pattern functions of this module
read their patterns as UTF-8, so they raise an error for it; match one
character with `"."` there instead.

`utf8.version` is the version of this module as a string, such as
`"0.4.0"`. Lua's `utf8` library has no such field.

Some routines are new, providing Unicode-specific functions:

### `utf8.escape(s)`

Expands the escape sequences in string `s` into UTF-8 characters. Supports
several escape formats:

- `%ddd` - decimal number of any length: converts Unicode code point to UTF-8 format
- `%{ddd}` - same as `%ddd` but with brackets
- `%uddd` - same as `%ddd`, 'u' stands for Unicode (the number is still decimal)
- `%u{ddd}` - same as `%{ddd}`
- `%xhhh` - hexadecimal version of `%ddd`
- `%x{hhh}` - same as `%xhhh`
- `%Uddd`, `%U{ddd}`, `%Xhhh`, `%X{hhh}` - same as the lowercase forms
- `%?` - '?' stands for any other character: the `%` is removed and the
  character is kept, so `%%` gives `%`

Without brackets, a number ends at the first character that is not a digit,
and that character is kept as it is: `%x48i` gives `Hi`. Use the bracket
form when a digit follows: `%{65}0` gives `A0`, while `%650` gives U+028A.

Code points above U+10FFFF are rejected. Surrogates (U+D800 to U+DFFF) are
accepted, but the result is not valid UTF-8, so functions such as
`utf8.codepoint` reject it unless their `lax` argument is given.

Returns the expanded UTF-8 string.

Malformed escapes raise an error, including a trailing `%`, a missing closing
`}` for `%{...}`, a missing digit after `%x`, `%u`, or `%{`, a character
other than a digit between brackets, and a code point above U+10FFFF.

**Example:**
```lua
local u = utf8.escape
print(u"%123%u123%{123}%u{123}%xABC%x{ABC}") --> "{{{{\u{ABC}\u{ABC}"
print(u"%%123%?%d%%u")                        --> "%123?d%u"
```

### `utf8.charpos(s [, n]) --> position, codepoint`

### `utf8.charpos(s, i, n) --> position, codepoint`

Converts UTF-8 character position `n` to byte offset `position`.

- `utf8.charpos(s)` — returns the position of the first character.
- `utf8.charpos(s, n)` — returns the byte position where the encoding of the `n`-th character of `s` starts (counting from position 1). A negative `n` counts from the end.
- `utf8.charpos(s, i, n)` — returns the byte position of the `n`-th character after byte position `i`. A negative `n` gets characters before position `i`. Positions before the start or after the end of `s` are taken as 1 or `#s + 1`. With `n = 0`, returns the character that contains byte `i`.

Note that `utf8.offset(s, n, i)` counts the character at `i` as the first, while `n` here counts the characters after it: for a positive `n`, `utf8.charpos(s, i, n)` is `utf8.offset(s, n + 1, i)`.

Also returns the code point at the resulting position. If there is no such character, returns no values (where `utf8.offset` returns `nil`). That includes the position just after the end, which `utf8.offset` returns.

Raises an error if the character at the resulting position is not valid UTF-8, or is followed by a stray continuation byte. The characters before it are not checked.

**Example:**
```lua
local pos, code = utf8.charpos("你好world", 3)
-- pos=7 (byte position of 'w'), code=119 (code point of 'w')

local pos, code = utf8.charpos("你好world", 1, 2)
-- pos=7 (2 characters after byte 1), code=119 (code point of 'w')
```

### `utf8.next(s [, i [, n]]) --> position, codepoint`

Iterates through the UTF-8 string `s`. If only `s` is given, it can be used as an iterator:
```lua
for pos, code in utf8.next, "utf8-string" do
  -- ...
end
```

If `s` and `i` are given, returns the byte position of the next UTF-8 character in the string after byte position `i`. If `i` and `n` are given, returns the byte position of the `n`-th UTF-8 character after byte position `i`. A negative `n` gets characters before position `i`. Position 0 is just before the first character, and positions after the end of `s` are taken as `#s + 1`. `n` defaults to 1 when `i` is given, and to 0 otherwise, so `utf8.next(s)` returns the first character; with `n = 0`, it returns the character that contains byte `i`. In a generic `for`, `i` is the position returned by the previous step.

Also returns the code point at the resulting position. If there is no such character, returns no values, which ends a generic `for`.

Raises an error if the character at the resulting position is not valid UTF-8, or is followed by a stray continuation byte. The characters before it are not checked.

**Example:**
```lua
local pos, code = utf8.next("你好", 1)
-- pos=4, code=22909 (next character after byte 1 is '好')

local pos, code = utf8.next("你好world", 1, 2)
-- pos=7, code=119 (2nd character after byte 1 is 'w')
```

### `utf8.insert(s [, n], substring) --> result`

Inserts `substring` into `s`. If `n` is given, inserts the substring before the `n`-th character of `s`; otherwise, `substring` will be appended to `s`. `n` can be negative. An `n` of 0, or one more than the number of characters, also appends; any other `n` outside `s` raises an error.

Returns the resulting string.

**Example:**
```lua
local result = utf8.insert("你好", "world")
-- result = "你好world"

local result = utf8.insert("你好", 2, "!")
-- result = "你!好"
```

### `utf8.remove(s [, i [, j]]) --> result`

Deletes a substring from `s`. If neither `i` nor `j` is given, deletes the last UTF-8 character in `s`. If only `i` is given, deletes characters from position `i` to the end of `s`. If `j` is given, deletes characters from position `i` to `j` (both inclusive). `i` and `j` can be negative.

`i` defaults to -1 even when `j` is given, so `utf8.remove(s, nil, j)` deletes at most the last character. Positions outside `s` are clamped to it, as in `utf8.sub`, and if `i` is after `j`, nothing is deleted.

Returns the resulting string.

**Example:**
```lua
local result = utf8.remove("你好world")
-- result = "你好worl" (last character removed)

local result = utf8.remove("你好world", 2, 3)
-- result = "你orld" (characters 2-3 removed: '好w')
```

### `utf8.width(s [, i [, j [, ambiwidth [, default]]]]) --> width`

Calculates the display width of UTF-8 string `s` (or a substring from byte position `i` to `j`). The default for `i` is 1 and for `j` is `#s`. If `s` is a number, it is treated as a code point (an integer from 0 to 0x10FFFF) and the width of that code point is returned.

If `ambiwidth` is given, characters with ambiguous width (East Asian Ambiguous) will be treated as having width `ambiwidth` (1 or 2). The default for `ambiwidth` is 1.

If `default` is given, it will be used as the width for unprintable characters. The default for `default` is 0. Neither `ambiwidth` nor `default` may be negative.

The width of fullwidth/doublewidth characters is 2, and the width of most other characters is 1. Non-spacing and enclosing marks (such as U+0301), control characters (such as `"\t"` and `"\n"`) and default-ignorable characters (such as U+200B) have width `default`.

`i` and `j` can be negative, counting from the end of `s`. `i` must lie from 1 to `#s + 1` and `j` must not be greater than `#s`; otherwise an error is raised. If `i` is after `j`, the range is empty and its width is 0. Invalid UTF-8 in the range, including encoded surrogates and code points above U+10FFFF, raises an error. As in `utf8.len`, a character that starts at or before `j` is counted whole, and an `i` inside a character is invalid UTF-8.

Returns the total display width in columns.

**Example:**
```lua
utf8.width("hello")              -- 5
utf8.width("你好")                -- 4 (2 characters × 2 width each)
utf8.width("hello world", 1, 5)  -- 5 (substring "hello")
utf8.width(0x4E2D)               -- 2 (code point for '中')
```

### `utf8.widthindex(s, width [, i [, j [, ambiwidth [, default]]]]) --> idx, offset, width`

Returns the index `idx` of the character that covers display column `width` in `s`, or in its substring from byte position `i` to `j`. The default for `i` is 1 and for `j` is `#s`. `idx` counts characters from byte position `i`, so it is a character index into `s` only when `i` is 1. This is the inverse operation of `utf8.width()`. `i`, `j` and invalid UTF-8 are handled as in `utf8.width`.

If `ambiwidth` is given, characters with ambiguous width will be treated as having width `ambiwidth` (1 or 2). The default for `ambiwidth` is 1.

If `default` is given, it will be used as the width for unprintable characters. The default for `default` is 0. Neither `ambiwidth` nor `default` may be negative.

If column `width` falls within the string, also returns `offset`, the column of `width` within that character (from 1 to the character's width), and `width`, the character's width. If the string is narrower than `width`, returns only `idx`, the number of characters in it.

**Example:**
```lua
local idx, offset, width = utf8.widthindex("你好world", 3)
-- idx=2 (second character '好'), offset=1, width=2

local idx, offset, width = utf8.widthindex("你好world", 4)
-- idx=2, offset=2 (width `4` is the second column of '好'), width=2
```

### `utf8.widthlimit(s, limit [, i [, j [, ambiwidth [, default]]]]) --> position, remain`

Finds the byte position `position` where truncation should occur to fit within a display width `limit`.

If `limit` is positive, truncates from the front (keeps prefix) and returns the ending byte position where the width limit is reached.

If `limit` is negative, truncates from the back (keeps suffix) and returns the starting byte position where the width limit (using absolute value) is reached.

`i` and `j` are byte positions. The default for `i` is 1 and for `j` is `#s`. They, and invalid UTF-8, are handled as in `utf8.width`.

If `ambiwidth` is given, characters with ambiguous width will be treated as having width `ambiwidth` (1 or 2). The default for `ambiwidth` is 1.

If `default` is given, it will be used as the width for unprintable characters. The default for `default` is 0. Neither `ambiwidth` nor `default` may be negative.

Returns the byte position `position` and the remaining width `remain`.  The `remain` value indicates the remaining width left unused after truncation. For a perfect fit, `remain` is 0. If the limit cannot be fully utilized, `remain` will be positive (for positive limit) or negative (for negative limit).

Zero-width characters, such as combining marks, are kept or dropped together with the character before them.

Notice that if even one byte can not put into `limit` space, this routine returns `i-1` for empty string (if `limit` is positive) or `j+1` (if `limit` is negative).

**Example:**
```lua
-- Truncate from front (keep prefix)
local pos, remain = utf8.widthlimit("hello world", 5)
-- pos=5, remain=0 (perfectly fits "hello")

-- Truncate from back (keep suffix)
local pos, remain = utf8.widthlimit("/path/to/file.lua", -8)
-- pos=10, remain=0 (starts at byte 10, "file.lua")

-- Truncate with remaining space
local pos, remain = utf8.widthlimit("world你好", 6)
-- pos=5, remain=1 ("world" fits in 5 columns, 1 column unused)

-- Substring truncation
local pos, remain = utf8.widthlimit("你好world", 3, 1, 11)
-- pos=3, remain=1 (first character '你' has width 2, leaving 1 column unused)
```

### `utf8.title(s) --> result`

### `utf8.fold(s) --> result`

Converts each code point of UTF-8 string `s` to its title case (for `utf8.title`), or its folded case (for `utf8.fold`, used for case-insensitive comparison). If `s` is a number, it is treated as a code point (an integer from 0 to 0x10FFFF) and a converted code point (number) is returned.

Returns the converted string (or code point). Invalid UTF-8 in `s`, including encoded surrogates and code points above U+10FFFF, raises an error.

`utf8.lower` and `utf8.upper` have the same extension.

All four functions use Unicode's simple case mappings, which map each code point to exactly one code point, with no word or context rules. So `utf8.title` does not capitalize words (it differs from `utf8.upper` only for a few characters, such as the digraph `ǆ`), `utf8.upper("ß")` stays `"ß"`, and `utf8.fold` does not turn `ß` into `ss`.

**Example:**

```lua
utf8.title("hello world")  -- "HELLO WORLD" (per code point, not per word)
utf8.title("ǆ")            -- "ǅ" (utf8.upper gives "Ǆ")
utf8.fold("STRASSE")       -- "strasse" (for comparison)
utf8.fold("Straße")        -- "straße"
utf8.upper(0x61)           -- 0x41 (code point 'a' -> 'A')
```

### `utf8.ncasecmp(a, b) --> result`

Compares strings `a` and `b` without case: both are case folded as by `utf8.fold`, and compared code point by code point. Returns -1 if `a` sorts first, 0 if they are equal after case folding, and 1 if `b` sorts first. Like `utf8.fold`, it uses simple case folding only, so `"ß"` and `"ss"` are not equal. Numbers are converted to strings, not treated as code points. Invalid UTF-8 raises an error when the comparison reaches it; whatever follows the first difference is not checked.

**Example:**
```lua
utf8.ncasecmp("Hello", "hello")  -- 0
utf8.ncasecmp("abc", "DEF")      -- -1
utf8.ncasecmp("ß", "ss")         -- 1
```

### `utf8.isvalid(s) --> boolean`

Checks whether `s` is a valid UTF-8 string. Returns `true` if valid, `false` otherwise.

**Example:**
```lua
utf8.isvalid("你好")       -- true
utf8.isvalid("\xFF\xFE")  -- false (invalid UTF-8)
```

### `utf8.clean(s [, replacement]) --> result, was_valid`

Replaces any invalid UTF-8 byte sequences in `s` with the replacement string `replacement`. If no replacement string is provided, the default is "�" (REPLACEMENT CHARACTER U+FFFD). Any number of consecutive invalid bytes will be replaced by a single copy of the replacement string.

Returns the cleaned string `result` and a boolean `was_valid` indicating whether the original string was valid (`true` if no replacements were made).

**Example:**
```lua
local clean, valid = utf8.clean("你好\xFFworld")
-- clean = "你好�world", valid = false

local clean, valid = utf8.clean("你好")
-- clean = "你好", valid = true
```

### `utf8.invalidoffset(s [, i]) --> position`

Returns the byte position `position` within `s` of the first invalid UTF-8 byte sequence (1 is the first byte of the string). If `s` is a valid UTF-8 string, returns `nil`. The optional `i` is the byte position where the search starts; the default is 1. A negative `i` counts from the end of the string, and if it is before the start of the string, the search starts at byte 1. If `i` is past the end of the string, the result is `nil`.

If `i` falls inside a character, the search starts at a continuation byte, so `i` itself is reported as invalid, just as `utf8.len(s, i)` reports it.

**Example:**

```lua
local pos = utf8.invalidoffset("你好\xFFworld")
-- pos = 7 (first invalid byte)

local pos = utf8.invalidoffset("你好")
-- pos = nil (valid string)

local pos = utf8.invalidoffset("你好", 2)
-- pos = 2 (byte 2 is inside "你")
```

### `utf8.isnfc(s) --> boolean`

Checks whether `s` is in Normal Form C.

**Normal Form C** means that whenever possible, combining marks are combined with a preceding codepoint. For example, instead of U+0041 (LATIN CAPITAL LETTER A) U+0301 (COMBINING ACUTE ACCENT), an NFC string will use U+00C1 (LATIN CAPITAL LETTER A WITH ACUTE). Also, some deprecated codepoints are converted to the recommended replacements.

Since the same sequence of characters can be represented in more than one way in Unicode, it is better to ensure strings are in Normal Form before comparing them.

Returns `true` if `s` is in NFC, `false` otherwise. An error may be raised if `s` is not a valid UTF-8 string.

**Example:**
```lua
utf8.isnfc("café")   -- true (if already NFC)
utf8.isnfc("cafe\u{0301}")  -- false (combining accent)
```

### `utf8.normalize_nfc(s) --> result, was_nfc`

Converts `s` to Normal Form C.

Returns the normalized string `result` and a boolean `was_nfc` indicating whether the original string was already in NFC (`true` if no modifications were made).

An error will be raised if `s` is not a valid UTF-8 string.

**Example:**
```lua
local normalized, was_nfc = utf8.normalize_nfc("cafe\u{0301}")
-- normalized = "café", was_nfc = false
```

### `utf8.grapheme_indices(s [, i [, j]]) --> iterator`

Returns an iterator which yields the starting byte index `from` and ending byte index `to` of each successive grapheme cluster in `s`. This range of bytes is inclusive of the endpoints, so the yielded values can be passed to `string.sub` to extract the grapheme cluster.

The default for `i` is 1 and for `j` is `#s`. If you provide `i` and `j` byte indices, then the iterator will only cover the requested byte range, and no cluster extends past `j`. `i` must be the first byte of a character and `j` the last byte of one, or `utf8.grapheme_indices` raises an error. Invalid UTF-8 inside the range raises an error when the iterator reaches it.

**Example:**
```lua
local count = 1
for from, to in utf8.grapheme_indices(s) do
  print("grapheme cluster "..count.." is from byte "..from.." to byte "..to)
  count = count + 1
end
```

## v0.4.0 Changes

### Lua 5.5 alignment

- `utf8.char` accepts code points up to 0x7FFFFFFF, as Lua does; 0.3.0
  rejected anything above U+10FFFF.
- `utf8.charpattern` accepts lead bytes up to 0xFD, as Lua does; it used to
  stop at 0xF4.
- `utf8.offset` reports an out-of-range `i` as "position out of bounds", as
  Lua does.
- `utf8.gmatch` honors Lua 5.4's `init` argument; it used to ignore it.
- `utf8.codes` raises on a stray continuation byte.

### Behavior changes

- `utf8.byte` rejects surrogates and code points above U+10FFFF unless `lax`
  is given; it used to return them.
- The case functions (`utf8.upper`, `utf8.lower`, `utf8.title`, `utf8.fold`)
  and `utf8.ncasecmp` reject surrogates and code points above U+10FFFF, and
  check a code point given as a number.
- The width functions reject surrogates and code points above U+10FFFF, and
  reject a negative `ambiwidth` or `default`.
- Control characters take the `default` width in the width functions.
- `utf8.widthlimit` keeps zero-width characters, such as combining marks,
  with the character before them.
- `utf8.reverse` keeps spacing marks with their base character, and keeps
  leading combining marks, which it used to drop.
- `utf8.reverse` raises on a stray continuation byte; 0.3.0 aborted the
  process on a failed assertion.
- `utf8.charpos` and `utf8.next` raise when the character they return is not
  valid UTF-8 or is followed by a stray continuation byte.
- `utf8.escape` raises for a code point above U+10FFFF and for `%x` or `%u`
  at the end of the input; both used to produce a result.
- A plain `utf8.find` reports only matches of whole characters.
- `%c` matches `\n` and `\r` again.
- A `%f` frontier raises "invalid UTF-8 code" when it has to decode an
  invalid byte on either side; it used to read that byte as code point 0.
- `utf8.gsub` accepts only ASCII digits as capture references in a
  replacement string.
- `utf8.grapheme_indices` checks `i` and `j`: `i` must be the first byte of a
  character and `j` the last byte of one, and no cluster extends past `j`.

### Other

- `unidata.h` still comes from Unicode 17.0.0; its tables are now `const` and
  its header records the Unicode version it was generated from.
- `parseucd.lua` reads the UCD files with one line parser, and checks that
  the generated tables are sorted and disjoint.
- Position captures in the pattern functions are converted to character
  indices in linear time, the table lookups are unified in two generated
  binary searches, and a 64-bit index no longer overflows a C `int`.
- A `just` file wraps the local workflow. The CI also runs the tests on i386
  and under AddressSanitizer and UndefinedBehaviorSanitizer, and checks the
  formatting, the version in `lua-utf8.d.lua` and that `parseucd.lua`
  reproduces `unidata.h`.
- The fuzzers build against any Lua version, and compare with ICU only where
  its Unicode version cannot matter.
- `lua-utf8.d.lua` matches the implementation, including the two forms of
  `utf8.insert`.

## v0.3.0 Changes

### Unicode 17.0.0

- `unidata.h` is generated from Unicode 17.0.0: NFC, case folding, categories,
  East Asian width and grapheme cluster data are updated.
- NFC conversion now handles `NFC_QC=Maybe` characters whose canonical
  decomposition can recompose with the surrounding context, for example
  `U+113C5` (TULU-TIGALARI VOWEL SIGN AI) and `U+16121`–`U+16128`
  (GURUNG KHEMA). These characters are NFC on their own and are now only
  decomposed when the context actually recomposes them.
- `utf8.isnfc` and `utf8.normalize_nfc` now use the same scan, and the second
  result of `utf8.normalize_nfc` always agrees with `utf8.isnfc(s)`.

### Behavior changes

- `utf8.escape` now raises an error for malformed escapes (a trailing `%`,
  `%x`/`%u` without digits, or an unclosed `%{...}`) instead of silently
  producing NUL bytes or accepting malformed input. This is a breaking change
  for code that relied on the old lenient behavior.
- `utf8.gmatch` and `utf8.gsub` now follow Lua 5.5's empty-match semantics on
  every supported Lua version: an empty match at the end position of the
  previous match is skipped. This fixes the extra empty matches reported in
  issue #64. On Lua 5.1, 5.2 and 5.3.0–5.3.2 hosts this can differ from
  that host's `string.gmatch`/`string.gsub`, which use the older semantics;
  the behavior is intentionally unified. Lua 5.3.3 and later already skip
  such matches.
- `utf8.gsub` now handles `nil`/`false` returns from replacement
  functions/tables consistently with Lua 5.5: the original text is kept and
  the substitution count is correct.

### Other

- Added `lua-utf8.d.lua` type definitions for LuaLS.
- The Unicode tables in `unidata.h` are `static` by default; define
  `UD_STATIC` to replace that storage class, for example `-DUD_STATIC=` to
  give the tables external linkage.
- Fixed MSVC 2026 conversion warnings and a missing `<limits.h>` include.

> Note: 0.2.1 was published through LuaRocks only (no GitHub release). It
> added Lua 5.5 support and fixed several `utf8.widthindex` / `utf8.char`
> edge cases; those changes are included in 0.3.0.

## v0.2.0 BREAKING CHANGES

### ⚠️ API Changes

**Parameter changes for existing functions:**

- **`utf8.width()`**: 
  - Old: `utf8.width(s[, ambi_is_double[, default_width]])`
  - New: `utf8.width(s[, i[, j[, ambiwidth[, default_width]]]])`
  - **Breaking**: `ambi_is_double` (boolean) replaced with `ambiwidth` (integer 1 or 2)
  - **Breaking**: New optional byte range parameters `i, j` inserted before `ambiwidth`

- **`utf8.widthindex()`**:
  - Old: `utf8.widthindex(s, width[, ambi_is_double[, default_width]])`
  - New: `utf8.widthindex(s, width[, i[, j[, ambiwidth[, default_width]]]])`
  - **Breaking**: Same parameter changes as `utf8.width()`

**New functions:**
- `utf8.widthlimit(s, limit[, i[, j[, ambiwidth[, default]]]])` - Find truncation point within width limit

### Migration Guide

**Most common usage (unaffected):**
```lua
-- These still work:
utf8.width("你好")  -- No parameters changed
utf8.widthindex("你好", 3)  -- No parameters changed
```

**If you used `ambi_is_double` parameter:**
```lua
-- Old (v0.1.x):
utf8.width(s, true, 1)      -- ambi_is_double=true means width 2
utf8.width(s, false, 1)     -- ambi_is_double=false means width 1

-- New (v0.2.x):
utf8.width(s, 1, #s, 2, 1)  -- ambiwidth=2
utf8.width(s, 1, #s, 1, 1)  -- ambiwidth=1
```

**Parameter mapping:**
- `ambi_is_double = true` → `ambiwidth = 2`
- `ambi_is_double = false` or `nil` → `ambiwidth = 1` or omit

### Rationale

- **Consistency**: All width functions now use `ambiwidth` (integer) instead of `ambi_is_double` (boolean)
- **Flexibility**: Byte range parameters `(i, j)` enable substring width calculation
- **Clarity**: Integer `ambiwidth` is more intuitive than boolean `ambi_is_double`

### Impact Assessment

Estimated affected users: < 5 out of 22 dependent packages (most don't pass `ambi_is_double`).

## Development

A [just](https://github.com/casey/just) file wraps the local workflow; run
`just --list` for the full list.

- `just` - build `lua-utf8.so` and run `test.lua`, `test_compat.lua`
  and `test_pm.lua`
- `just build` - build `lua-utf8.so` only
- `just fmt` - format `lutf8lib.c` with `clang-format`
- `just cov` - remove the previous build and coverage artifacts, rebuild with
  `--coverage` through `luarocks make`, run the three test suites and print
  the `lcov` summary for `lutf8lib.c`; needs `luarocks` and `lcov`, and
  writes `coverage.info` and `lutf8lib.info` in the repository root
- `just check-sig` - list the function signatures in `lutf8lib.c` that span two
  or three lines; needs `python3`
- `just luals` - check `test*.lua` and `lua-utf8.d.lua` with
  `lua-language-server` at `Warning` level; LuaLS diagnoses a whole workspace
  and its `--check` wants a directory, so the recipe copies them into a
  scratch one and removes it afterwards, and it exits non-zero when LuaLS
  reports anything; needs `lua-language-server`

The `build` and `test` recipes (the default target is `test`) read these
environment variables, with the defaults shown:

- `CC` - C compiler, default `cc`
- `LUA` - Lua interpreter used to run the tests, default `lua`
- `LUA_INC` - directory holding the Lua headers, default
  `/opt/homebrew/include/lua`
- `LUA_LIB` - directory holding the Lua library, default `/opt/homebrew/lib`

`just cov` uses the `luarocks`, `lua` and `lcov` found on `PATH` and
does not read `LUA`.

`unidata.h` is generated by `parseucd.lua`. To regenerate it, put the Unicode
Character Database files listed at the top of the script in a `UCD` directory
in the repository root and run `lua parseucd.lua` there, with Lua 5.2 or later.

The libFuzzer harnesses in `fuzzer/` need clang with libFuzzer, `pkg-config`,
the Lua development files and ICU. On Debian and Ubuntu, install `clang
libclang-rt-dev pkg-config liblua5.1-0-dev libicu-dev`. In `fuzzer/`, `make`
builds them and `make fuzz` runs each for 60 seconds (`make fuzz SECS=600` for
longer), keeping the inputs it finds in `fuzzer/corpus/` for the next run.
`make LUA=lua5.4` builds against another Lua, as `pkg-config` names it; the
default is `lua5.1`.

A failure stops `make fuzz` and leaves the input in a `crash-*` file;
`./fuzz-clean crash-...` (with the harness that failed) runs it again. Run a
harness directly to pass other libFuzzer options, for example
`./fuzz-clean -max_total_time=60 corpus/fuzz-clean`.

`fuzz-normalize` and `fuzz-grapheme` compare the module with ICU, which must
implement the same Unicode version as `unidata.h` (Unicode 17, ICU 78) for a
full comparison. With an older ICU, `fuzz-normalize` skips characters that
version lacks, and `fuzz-grapheme` only checks for crashes.

On macOS, Apple's clang has no libFuzzer; install `llvm`, `lua`, `icu4c` and
`pkgconf` with Homebrew, and `make` uses them.

## Improvements Needed

- Add Lua 5.3 spec test-suite
- More test cases
- Full grapheme-cluster support in `utf8.reverse` and `utf8.width`: combining
  marks are handled, but other clusters such as emoji ZWJ sequences are not


## License
MIT License, the same license as Lua (http://www.lua.org/license.html); see [LICENSE](LICENSE).
