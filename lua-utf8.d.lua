--- @meta lua-utf8

-- Type definitions for luautf8 (https://github.com/starwing/luautf8).
-- API reference: README.md. Compatible with Lua 5.3 utf8 library.

local utf8 = {}

-- ================================ Constants ================================

--- Version of this library, the value LU_VERSION in lutf8lib.c holds.
--- @type string
utf8.version = "0.3.0"

--- Pattern matching the exact location of a UTF-8 byte sequence in a string.
utf8.charpattern = "[\0-\x7F\xC2-\xFD][\x80-\xBF]*"

-- ==================== Lua 5.3 utf8 compatibility ====================

--- Returns the byte positions where the n-th character of s, counting from
--- the character at byte position i (default 1, or #s + 1 when n is
--- negative), starts and ends, as Lua 5.5 does. With n = 0, returns the
--- character that contains byte i. Returns nil if there is no such character.
--- @param s string
--- @param n integer
--- @param i? integer
--- @return integer? start
--- @return integer? last
function utf8.offset(s, n, i) end

--- Returns the code points of the substring starting at byte position i and
--- ending at byte position j (both inclusive, default 1 and i). When lax is
--- true, invalid code points such as surrogates are returned instead of
--- raising an error; malformed byte sequences always raise.
--- @param s string
--- @param i? integer
--- @param j? integer
--- @param lax? boolean
--- @return integer ...
function utf8.codepoint(s, i, j, lax) end

--- Returns an iterator over the UTF-8 characters of s, giving the byte
--- position and code point of each. When lax is true, invalid code points
--- such as surrogates are returned instead of raising an error; malformed
--- byte sequences always raise.
--- @param s string
--- @param lax? boolean
--- @return fun(s: string, i: integer): integer?, integer?
--- @return string
--- @return integer start
function utf8.codes(s, lax) end

-- ==================== string module compatibility ====================

--- Returns the code points of the characters of s from character position i
--- to j (default 1 and i). Raises an error on invalid UTF-8. When lax is
--- true, invalid code points such as surrogates are returned instead of
--- raising an error; malformed byte sequences always raise.
--- @param s string
--- @param i? integer
--- @param j? integer
--- @param lax? boolean
--- @return integer ...
function utf8.byte(s, i, j, lax) end

--- Returns a string with each argument, a code point from 0 to 0x7FFFFFFF
--- as in Lua, converted to a UTF-8 byte sequence.
--- @param ... integer
--- @return string
function utf8.char(...) end

--- Finds the first occurrence of pattern in s. Returns nil if not found.
--- The captures follow the two positions, and a position capture is an
--- integer. init and all positions are character indices, not bytes.
--- @param s string
--- @param pattern string
--- @param init? integer
--- @param plain? boolean
--- @return integer? start
--- @return integer? end
--- @return string|integer|nil ...
function utf8.find(s, pattern, init, plain) end

--- Returns an iterator over all non-overlapping matches of pattern in s,
--- yielding the captures of each match; a position capture is an integer.
--- The search starts at character index init (default 1), as in Lua 5.4.
--- @param s string
--- @param pattern string
--- @param init? integer
--- @return fun(): string|integer ...
function utf8.gmatch(s, pattern, init) end

--- Replaces every occurrence of pattern with repl, returning the new string
--- and the number of substitutions.
--- @param s string
--- @param pattern string
--- @param repl string|number|table|function
--- @param n? integer
--- @return string
--- @return integer
function utf8.gsub(s, pattern, repl, n) end

--- Returns the number of UTF-8 characters in s, or nil plus the byte position
--- of the first invalid sequence when s is not valid UTF-8. When lax is true,
--- invalid sequences are counted leniently instead of failing.
--- @param s string
--- @param i? integer
--- @param j? integer
--- @param lax? boolean
--- @return integer? len
--- @return integer? invalidpos
function utf8.len(s, i, j, lax) end

--- Converts s to lowercase, code point by code point (simple case mapping).
--- With an integer argument (0 to 0x10FFFF), converts a code point.
--- @overload fun(s: string): string
--- @overload fun(cp: integer): integer
--- @param s string|integer
--- @return string|integer
function utf8.lower(s) end

--- Matches pattern in s, returning the captures (or the whole match), or nil
--- when there is no match. A position capture is an integer. init and
--- position captures are character indices, not bytes.
--- @param s string
--- @param pattern string
--- @param init? integer
--- @return string|integer|nil ...
function utf8.match(s, pattern, init) end

--- Returns the reverse of s. Reverses by character, not by byte, and keeps
--- combining marks after the character they follow. When lax is true, each
--- code point is reversed on its own, and invalid sequences are reversed
--- leniently without raising an error.
--- @param s string
--- @param lax? boolean
--- @return string
function utf8.reverse(s, lax) end

--- Returns the substring of s starting at i and ending at j (default -1).
--- @param s string
--- @param i integer
--- @param j? integer
--- @return string
function utf8.sub(s, i, j) end

--- Converts s to uppercase, code point by code point (simple case mapping).
--- With an integer argument (0 to 0x10FFFF), converts a code point.
--- @overload fun(s: string): string
--- @overload fun(cp: integer): integer
--- @param s string|integer
--- @return string|integer
function utf8.upper(s) end

-- ======================== Unicode-specific ========================

--- Expands escapes in s into UTF-8 characters: %ddd, %{ddd}, %uddd, %u{ddd}
--- (decimal), %xhhh, %x{hhh} (hexadecimal), the same with %U and %X, and %?
--- for any other character, which yields that character. Code points above
--- U+10FFFF raise an error. A number s is converted to a string first; it is
--- not a code point.
--- @param s string|number
--- @return string
function utf8.escape(s) end

--- Converts UTF-8 character position n to byte position, also returning the
--- code point at the resulting position. Raises an error if that character
--- is not valid UTF-8.
--- With one optional argument it is n; with two optional arguments they are
--- i (byte position) and n (character count after i). Returns nothing when
--- there is no such position.
--- @overload fun(s: string, n?: integer): integer?, integer?
--- @param s string
--- @param i integer
--- @param n integer
--- @return integer? position
--- @return integer? codepoint
function utf8.charpos(s, i, n) end

--- Iterates through s: returns the byte position of the next character after
--- i (or the n-th character), plus its code point. With only s given it
--- returns the first character; utf8.next itself is the iterator, as in
--- `for pos, code in utf8.next, s do`. Returns nothing past the end. Raises
--- an error if that character is not valid UTF-8.
--- @param s string
--- @param i? integer
--- @param n? integer
--- @return integer? position
--- @return integer? codepoint
function utf8.next(s, i, n) end

--- Inserts substring into s: before the n-th character, or at the end when n
--- is 0, one more than the number of characters, or not given.
--- @overload fun(s: string, substring: string): string
--- @param s string
--- @param n integer
--- @param substring string
--- @return string
function utf8.insert(s, n, substring) end

--- Deletes a substring from s: from i to j (inclusive), or the last character
--- when neither is given.
--- @param s string
--- @param i? integer
--- @param j? integer
--- @return string
function utf8.remove(s, i, j) end

--- Calculates the display width of s (or of a substring) in columns, or of a
--- single code point (0 to 0x10FFFF) when given a number. ambiwidth and
--- default_width must not be negative.
--- @overload fun(s: string, i?: integer, j?: integer, ambiwidth?: 1|2, default_width?: integer): integer
--- @overload fun(cp: integer, ambiwidth?: 1|2, default_width?: integer): integer
--- @param s string|integer
--- @return integer
function utf8.width(s, i, j, ambiwidth, default_width) end

--- Returns the character index idx at display width in s, plus offset (which
--- column within idx-th character) and the character's width. Past the end
--- of s it returns idx alone.
--- @param s string
--- @param width integer
--- @param i? integer
--- @param j? integer
--- @param ambiwidth? 1|2
--- @param default_width? integer
--- @return integer idx
--- @return integer? offset
--- @return integer? width
function utf8.widthindex(s, width, i, j, ambiwidth, default_width) end

--- Finds the byte position where truncation should occur to fit within a
--- display width limit (negative limit truncates from the back).
--- @param s string
--- @param limit integer
--- @param i? integer
--- @param j? integer
--- @param ambiwidth? 1|2
--- @param default_width? integer
--- @return integer position
--- @return integer remain
function utf8.widthlimit(s, limit, i, j, ambiwidth, default_width) end

--- Converts each code point of s to title case (simple case mapping; words
--- are not capitalized). With an integer argument (0 to 0x10FFFF), converts a
--- code point.
--- @overload fun(s: string): string
--- @overload fun(cp: integer): integer
--- @param s string|integer
--- @return string|integer
function utf8.title(s) end

--- Converts s to folded case (for case-insensitive comparison), code point
--- by code point (simple case folding, so "ß" stays "ß"). With an integer
--- argument (0 to 0x10FFFF), converts a code point.
--- @overload fun(s: string): string
--- @overload fun(cp: integer): integer
--- @param s string|integer
--- @return string|integer
function utf8.fold(s) end

--- Compares a and b after simple case folding, code point by code point:
--- -1 if a sorts first, 0 if equal after folding, 1 if b sorts first.
--- Numbers are converted to strings.
--- @param a string|number
--- @param b string|number
--- @return -1|0|1
function utf8.ncasecmp(a, b) end

--- Returns true if s is a valid UTF-8 string.
--- @param s string
--- @return boolean
function utf8.isvalid(s) end

--- Replaces invalid UTF-8 byte sequences in s with replacement (default: U+FFFD).
--- @param s string
--- @param replacement? string
--- @return string result
--- @return boolean was_valid
function utf8.clean(s, replacement) end

--- Returns the byte position of the first invalid byte sequence from byte i
--- (default 1; negative counts from the end, clamped to the start), or nil.
--- If byte i is inside a character, i itself is reported as invalid.
--- @param s string
--- @param i? integer
--- @return integer?
function utf8.invalidoffset(s, i) end

--- Returns true if s is in Normal Form C. Raises an error for invalid UTF-8.
--- @param s string
--- @return boolean
function utf8.isnfc(s) end

--- Converts s to Normal Form C.
--- @param s string
--- @return string result
--- @return boolean was_nfc
function utf8.normalize_nfc(s) end

--- Returns an iterator over grapheme clusters of s, yielding the inclusive
--- byte range [from, to] of each cluster, which never extends past j. i and
--- j must be on character boundaries; invalid UTF-8 raises an error when the
--- iterator reaches it.
--- @param s string
--- @param i? integer
--- @param j? integer
--- @return fun(): integer, integer
function utf8.grapheme_indices(s, i, j) end

return utf8
