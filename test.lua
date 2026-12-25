local utf8 = require 'lua-utf8'
--- @diagnostic disable-next-line: deprecated
local unpack = unpack or table.unpack
local E = utf8.escape

local function get_codes(s)
   return table.concat({ utf8.byte(s, 1, -1) }, ' ')
end

--- @param f fun()
local function assert_error(f, msg)
   local s, e = pcall(f)
   return assert(not s and tostring(assert(e)):match(msg))
end

-- integers reach C as 32-bit ints on 32-bit Lua 5.1 and LuaJIT, so values
-- beyond that range are only tested where lua_Integer is wider
local int64 = select(2, pcall(utf8.width, 0xAD, 1, 2 ^ 31)) == 2 ^ 31
local function wide(...)
   if int64 then return ... end
end

local t = { 20985, 20984, 26364, 25171, 23567, 24618, 20861 }
-- test escape & len
assert(get_codes(E "%123%xabc%x{ABC}%d%u{456}") == '123 2748 2748 100 456')
assert_error(function() E "%x{xyz}" end, "invalid escape 'x'")

local s = E('%' .. table.concat(t, '%'))
assert(utf8.len(s) == 7)
assert(get_codes(s) == table.concat(t, ' '))


-- test offset

assert(utf8.offset("中国", 0) == 1)
assert(utf8.offset("中国", 0, 1) == 1)
assert(utf8.offset("中国", 0, 2) == 1)
assert(utf8.offset("中国", 0, 3) == 1)
assert(utf8.offset("中国", 0, 4) == 4)
assert(utf8.offset("中国", 0, 5) == 4)
assert(utf8.offset("中国", 1) == 1)
assert_error(function() utf8.offset("中国", 1, 2) end,
   "initial position is a continuation byte")
assert(utf8.offset("中国", 2) == 4)
assert(utf8.offset("中国", 3) == 7)
assert(utf8.offset("中国", 4) == nil)
assert(utf8.offset("中国", -1, -3) == 1)
assert(utf8.offset("中国", -1, 1) == nil)
-- a negative n counts back from the end of the string by default
assert(utf8.offset("abc", -1) == 3)
assert(utf8.offset("a中", -1) == 2 and utf8.offset("a中", -2) == 1)
assert(utf8.offset("a中", -3) == nil)
-- charpos clamps a too-far negative offset to 1
assert(select(1, utf8.charpos("abc", -100, 1)) == 2)
-- positions after the end are taken as #s + 1, and with n = 0, next() finds
-- no character at position 0
for _, f in ipairs { utf8.charpos, utf8.next } do
   for _, i in ipairs { 5, 100, wide(math.maxinteger or (2 ^ 53)) } do
      assert(select('#', f("abc", i, 0)) == 0 and select('#', f("abc", i, 1)) == 0)
      assert(f("abc", i, -1) == 3 and f("abc", i, -3) == 1)
   end
end
assert(select('#', utf8.next("abc", 0, 0)) == 0)
assert(select('#', utf8.next("abc", -100, 0)) == 0)
assert(utf8.next("abc", 0) == 1)
-- insert rejects an out-of-range numeric index
assert_error(function() utf8.insert("abc", 99, "X") end, "invalid index")

-- test byte
local function assert_table_equal(t1, t2, i, j)
   i = i or 1
   j = j or #t2
   local len = j - i + 1
   local has_nil = false
   for cur = 1, len do
      assert(t1[cur] == t2[cur + i - 1])
      if t1[cur] == nil then
         has_nil = true
      end
   end
   if not has_nil then
      assert(#t1 == len)
   end
end
assert_table_equal({ utf8.byte(s, 2) }, t, 2, 2)
assert_table_equal({ utf8.byte(s, 1, -1) }, t)
assert_table_equal({ utf8.byte(s, -100) }, {})
assert_table_equal({ utf8.byte(s, -100, -200) }, {})
assert_table_equal({ utf8.byte(s, -200, -100) }, {})
assert_table_equal({ utf8.byte(s, 100) }, {})
assert_table_equal({ utf8.byte(s, 100, 200) }, {})
assert_table_equal({ utf8.byte(s, 200, 100) }, {})
-- utf8.byte rejects invalid UTF-8, including encoded surrogates and code
-- points above U+10FFFF, as utf8.codepoint does; with lax it returns those
-- code points, but still rejects malformed sequences
for _, bad in ipairs { "\255", "a\192\128" } do
   assert_error(function() utf8.byte(bad, 1, -1) end, "invalid UTF%-8 code")
   assert_error(function() utf8.byte(bad, 1, -1, true) end, "invalid UTF%-8 code")
end
for bad, cp in pairs { ["\237\160\128"] = 0xD800, ["\244\144\128\128"] = 0x110000,
   ["\248\136\136\136\136"] = 0x208208 } do
   assert_error(function() utf8.byte(bad, 1, -1) end, "invalid UTF%-8 code")
   assert(utf8.byte(bad, 1, -1, true) == cp)
end
assert(utf8.byte("a\237\160\128b", 2, 2, true) == 0xD800)
-- lead bytes 0xFE and 0xFF start no sequence, even with lax
for _, bad in ipairs { "\254\128\128\128\128\128\128", "\255\128\128\128\128\128\128\128" } do
   assert_error(function() utf8.byte(bad, 1, -1, true) end, "invalid UTF%-8 code")
   assert_error(function() utf8.codepoint(bad, 1, -1, true) end, "invalid UTF%-8 code")
end
do -- utf8.byte reserves stack space for every code point it returns (7500
   -- values in 15000 bytes, within the 8000-slot limit of Lua 5.1 and LuaJIT)
   local long = ("a\228\184\173"):rep(2500) .. ("\228\184\173"):rep(2500)
   local t = { utf8.byte(long, 1, -1) }
   assert(#t == 7500 and t[1] == 0x61 and t[7500] == 0x4E2D)
end


-- test char
assert(s == utf8.char(unpack(t)))
assert_error(function() utf8.char(-1) end, "bad argument #1 to 'char' %(value out of range%)");
-- like Lua's utf8.char, it accepts values up to 0x7FFFFFFF (six bytes)
assert(utf8.char(0x110000) == "\244\144\128\128")
assert(utf8.char(0x7FFFFFFF) == "\253\191\191\191\191\191")
for _, big in ipairs { wide(0x80000000, 2 ^ 32, 2 ^ 32 + 65, -2 ^ 32, math.maxinteger or (2 ^ 53)) } do
   assert_error(function() utf8.char(65, big) end, "bad argument #2 to 'char' %(value out of range%)")
end
assert(utf8.char(0x10FFFF) == "\244\143\191\191")

-- test range
for i = 1, #t do
   assert(utf8.byte(s, i) == t[i])
end

-- test sub
assert(get_codes(utf8.sub(s, 2, -2)) == table.concat(t, ' ', 2, #t - 1))
assert(get_codes(utf8.sub(s, -100)) == table.concat(t, ' '))
assert(get_codes(utf8.sub(s, -100, -200)) == "")
assert(get_codes(utf8.sub(s, -100, -100)) == "")
assert(get_codes(utf8.sub(s, -100, 0)) == "")
assert(get_codes(utf8.sub(s, -200, -100)) == "")
assert(get_codes(utf8.sub(s, 100, 200)) == "")
assert(get_codes(utf8.sub(s, 200, 100)) == "")


-- test insert/remove
assert(utf8.insert("abcdef", "...") == "abcdef...")
assert(utf8.insert("abcdef", 0, "...") == "abcdef...")
assert(utf8.insert("abcdef", 1, "...") == "...abcdef")
assert(utf8.insert("abcdef", 6, "...") == "abcde...f")
assert(utf8.insert("abcdef", 7, "...") == "abcdef...")
assert(utf8.insert("abcdef", 3, "...") == "ab...cdef")
assert(utf8.insert("abcdef", -3, "...") == "abc...def")
assert(utf8.insert("你好", 0, "!") == "你好!")
assert(utf8.insert("你好", 3, "!") == "你好!")
assert(utf8.insert("你好", -1, "!") == "你!好")
assert_error(function() utf8.insert("你好", 4, "!") end, "invalid index")
assert_error(function() utf8.insert("你好", -3, "!") end, "invalid index")
-- inserting an empty string returns s, after checking n
assert(utf8.insert("你好", "") == "你好")
assert(utf8.insert("你好", 2, "") == "你好")
assert_error(function() utf8.insert("你好", 4, "") end, "invalid index")
-- with three arguments the second is n, also as a numeric string
--- @diagnostic disable-next-line: param-type-mismatch
assert(utf8.insert("abcdef", "3", "...") == "ab...cdef")
--- @diagnostic disable-next-line: param-type-mismatch
assert(utf8.insert("abcdef", "0", "...") == "abcdef...")
--- @diagnostic disable-next-line: param-type-mismatch
assert_error(function() utf8.insert("abcdef", "x", "...") end, "number expected")
if math.type then
   --- @diagnostic disable-next-line: param-type-mismatch
   assert_error(function() utf8.insert("abcdef", 1.5, "...") end, "integer representation")
end
-- with no indices, remove deletes the last character
assert(utf8.remove("abcdef") == "abcde")
assert(utf8.remove("你好world") == "你好worl")
assert(utf8.remove("你好") == "你")
assert(utf8.remove("") == "")
assert(utf8.remove("你好world", 2, 3) == "你orld")
assert(utf8.remove("abcdef", 3, 3) == "abdef")
assert(utf8.remove("abcdef", 3, 4) == "abef")
assert(utf8.remove("abcdef", 4, 3) == "abcdef")
assert(utf8.remove("abcdef", -3, -3) == "abcef")
assert(utf8.remove("abcdef", 100) == "abcdef")
assert(utf8.remove("abcdef", -100) == "")
assert(utf8.remove("abcdef", -100, 0) == "abcdef")
assert(utf8.remove("abcdef", -100, -200) == "abcdef")
assert(utf8.remove("abcdef", -200, -100) == "abcdef")
assert(utf8.remove("abcdef", 100, 200) == "abcdef")
assert(utf8.remove("abcdef", 200, 100) == "abcdef")
assert(utf8.remove("abcdef", nil, 3) == "abcdef")
assert(utf8.remove("abcdef", nil, 6) == "abcde")

-- indices beyond the range of a C int must not wrap around to small ones
-- (skipped on Lua 5.1, 5.2 and LuaJIT, which lack math.maxinteger)
if math.maxinteger then
   local big = math.tointeger(2 ^ 32 + 1)
   assert(big)
   local M, m = math.maxinteger, math.mininteger
   assert(utf8.sub("abc", big) == "")
   assert(utf8.sub("abc", 1, big) == "abc")
   assert(utf8.sub("abc", -big - 1) == "abc")
   assert(utf8.sub("中国", M) == "")
   assert(utf8.sub("中国", m, M) == "中国")
   assert(utf8.byte("abc", big) == nil)
   assert(utf8.find("abc", "a", big) == nil)
   assert(utf8.find("中国", "国", m) == 2)
   assert(utf8.match("abc", ".", big) == nil)
   assert(utf8.remove("abc", big + 1) == "abc")
   assert(utf8.remove("中国", m) == "")
   assert_error(function() utf8.insert("abc", big, "X") end, "invalid index")
   assert_error(function() utf8.insert("abc", M, "X") end, "invalid index")
   assert_error(function() utf8.insert("abc", m, "X") end, "invalid index")
end

do
   local s = E "a%255bc"
   assert(utf8.len(s, 4))
   assert(string.len(s) == 5)
   assert(utf8.charpos(s) == 1)
   assert(utf8.charpos(s, 0) == 1)
   assert(utf8.charpos(s, 1) == 1)
   assert(utf8.charpos(s, 2) == 2)
   assert(utf8.charpos(s, 3) == 4)
   assert(utf8.charpos(s, 4) == 5)
   assert(utf8.charpos(s, 5) == nil)
   assert(utf8.charpos(s, 6) == nil)
   assert(utf8.charpos(s, -1) == 5)
   assert(utf8.charpos(s, -2) == 4)
   assert(utf8.charpos(s, -3) == 2)
   assert(utf8.charpos(s, -4) == 1)
   assert(utf8.charpos(s, -5) == nil)
   assert(utf8.charpos(s, -6) == nil)
   assert(utf8.charpos(s, 3, -1) == 2)
   assert(utf8.charpos(s, 3, 0) == 2)
   assert(utf8.charpos(s, 3, 1) == 4)
   assert(utf8.charpos(s, 6, -3) == 2)
   assert(utf8.charpos(s, 6, -4) == 1)
   assert(utf8.charpos(s, 6, -5) == nil)
end

-- README examples
assert(utf8.charpos("你好world", 3) == 7 and select(2, utf8.charpos("你好world", 3)) == 119)
assert(utf8.charpos("你好world", 1, 2) == 7 and select(2, utf8.charpos("你好world", 1, 2)) == 119)
assert(utf8.next("你好", 1) == 4 and select(2, utf8.next("你好", 1)) == 22909)
assert(utf8.next("你好world", 1, 2) == 7 and select(2, utf8.next("你好world", 1, 2)) == 119)
-- charpos(s, i, n) counts n characters after i, so for n > 0 it is
-- offset(s, n + 1, i); with n = 0 both give the character containing byte i
do
   local str = "你好world"
   for _, i in ipairs { 1, 4, 7, 9 } do
      for n = 0, 4 do
         local o = utf8.offset(str, n == 0 and 0 or n + 1, i)
         if o and o <= #str then
            assert(utf8.charpos(str, i, n) == o)
         else -- no character, or just after the end
            assert(select('#', utf8.charpos(str, i, n)) == 0)
         end
         assert(utf8.next(str, i, n) == utf8.charpos(str, i, n))
      end
   end
   assert(utf8.next(str) == 1 and utf8.next(str, 1) == 4 and utf8.next(str, 5, 0) == 4)
   assert(utf8.next(str, 9, -3) == 4 and utf8.next(str, 7, -2) == 1)
   -- no such character: no values, also just after the end
   assert(utf8.offset("abc", 4) == 4 and select('#', utf8.charpos("abc", 4)) == 0)
   assert(select('#', utf8.next("abc", 3)) == 0 and select('#', utf8.offset("abc", 5)) == 1)
end
-- charpos() and next() raise if the character they return is not valid
-- UTF-8 or is followed by a stray continuation byte, as codes() does
for _, c in ipairs { { "\255abc", 1 }, { "\192\128", 1 }, { "a\228\184", 2 },
   { "\237\160\128", 1 }, { "\244\144\128\128", 1 },
   { "a\195\169\169b", 2 }, { "\128a", 1 } } do
   assert_error(function() utf8.charpos(c[1], c[2]) end, "invalid UTF%-8 code")
end
assert(select(2, utf8.charpos("\0abc", 1)) == 0)
assert_error(function() for _ in utf8.next, "a\255b" do end end, "invalid UTF%-8 code")
assert_error(function() for _ in utf8.next, "a\128b" do end end, "invalid UTF%-8 code")

local idx = 1
for pos, code in utf8.next, s do
   assert(t[idx] == code)
   idx = idx + 1
end

assert(utf8.ncasecmp("abc", "AbC") == 0)
assert(utf8.ncasecmp("abc", "AbE") == -1)
assert(utf8.ncasecmp("abe", "AbC") == 1)
assert(utf8.ncasecmp("abc", "abcdef") == -1)
assert(utf8.ncasecmp("abcdef", "abc") == 1)
assert(utf8.ncasecmp("abZdef", "abcZef") == 1)
-- README examples: simple case mappings only, applied per code point
assert(utf8.title("hello world") == "HELLO WORLD")
assert(utf8.title("ǆ") == "ǅ" and utf8.upper("ǆ") == "Ǆ")
assert(utf8.fold("STRASSE") == "strasse" and utf8.fold("Straße") == "straße")
assert(utf8.upper("ß") == "ß" and utf8.upper(0x61) == 0x41)
assert(utf8.ncasecmp("ß", "ss") == 1)
-- non-ASCII case mappings, for strings and code points
assert(utf8.upper("éσдж") == "ÉΣДЖ" and utf8.lower("ÉΣДЖ") == "éσдж")
assert(utf8.upper(0xE9) == 0xC9 and utf8.lower(0x3A3) == 0x3C3)
assert(utf8.fold("ΣΑς") == "σασ" and utf8.ncasecmp("ΣΑΣ", "σας") == 0)
-- fold and lower differ: MICRO SIGN folds to GREEK SMALL LETTER MU
assert(utf8.fold(0xB5) == 0x3BC and utf8.lower(0xB5) == 0xB5)
assert(utf8.ncasecmp("µ", "μ") == 0)
assert(utf8.ncasecmp("", "") == 0 and utf8.ncasecmp("", "a") == -1)
assert(utf8.ncasecmp("a\0", "a") == 1 and utf8.ncasecmp("a", "a\0") == -1)
-- encoded surrogates and code points above U+10FFFF are invalid, as for fold
assert_error(function() utf8.ncasecmp("a\237\160\128", "a\237\160\128") end, "invalid UTF%-8 code")
assert_error(function() utf8.ncasecmp("\244\144\128\128", "a") end, "invalid UTF%-8 code")

assert(utf8.gsub("x^[]+$", "%p", "%%%0") == "x%^%[%]%+%$")


-- test invalid

-- 1110-1010 10-000000 0110-0001
do
   local s = "\234\128\97"
   assert(utf8.len(s, nil, nil, true) == 2)
   assert_table_equal({ utf8.len(s) }, { nil, 1 }, 1, 2)

   -- 1111-0000 10-000000 10-000000 ...
   s = "\240\128\128\128\128"
   assert_table_equal({ utf8.len(s) }, { nil, 1 }, 1, 2)
end

-- utf8.len counts the characters that start in bytes i to j
do
   local s = "你好world"
   assert(utf8.len(s, 4, 6) == 1 and utf8.len(s, 1, 4) == 2)
   assert(utf8.len(s, 7) == 5 and utf8.len(s, -5) == 5)
   assert_table_equal({ utf8.len(s, 2) }, { nil, 2 }, 1, 2)
   -- surrogates and code points above U+10FFFF are invalid
   assert_table_equal({ utf8.len("a\237\160\128") }, { nil, 2 }, 1, 2)
   assert_table_equal({ utf8.len("\244\144\128\128") }, { nil, 1 }, 1, 2)
end


-- test compose
local function assert_fail(f, patt)
   local ok, msg = pcall(f)
   assert(not ok)
   assert(assert(msg):match(patt), msg)
end
do
   local s = "नमस्ते"
   assert(utf8.len(s) == 6)
   assert(utf8.reverse(s) == "तेस्मन")
   assert(utf8.reverse(s .. " ", true) == " ेत्समन")
   assert(utf8.match(s .. '\2', "%g+") == s)
   assert_fail(function() utf8.reverse(E "%xD800") end, "invalid UTF%-8 code")
   -- README example: lax mode reverses each code point on its own
   assert(utf8.reverse("e\204\129x") == "xe\204\129")
   assert(utf8.reverse("e\204\129x", true) == "x\204\129e")
   -- U+0300 is the first combining mark; U+02FF before it is not one
   assert(utf8.reverse("e\204\128x") == "xe\204\128")
   assert(utf8.reverse("e\203\191x") == "x\203\191e")
   -- combining marks with no base character before them are kept
   assert(utf8.reverse("\204\129") == "\204\129")
   assert(utf8.reverse("\204\129\204\162ab") == "ba\204\129\204\162")
   assert(utf8.reverse("a\204\129b") == "ba\204\129")
   -- spacing marks stay with their base too, as in a grapheme cluster
   assert(utf8.reverse("xका") == "काx" and utf8.reverse("xকা") == "কাx")
   assert(utf8.reverse("xका", true) == "ाकx")
   -- stray continuation bytes after a character used to abort on an assert
   for _, bad in ipairs { "a\128", "abc\128", "a\128\128", "\195\169\128", "\128" } do
      assert_error(function() utf8.reverse(bad) end, "invalid UTF%-8 code")
   end
end


-- test match
assert(utf8.match('', '%c') == nil) -- %c does not match U+F000
-- %c matches every ASCII control, like string patterns (CR and LF too)
for _, c in ipairs { "\0", "\t", "\n", "\r", "\31", "\127" } do
   assert(utf8.find(c, "^%c$") == 1)
   assert(utf8.find(c, "^%C$") == nil)
end
assert(utf8.gsub("a\r\nb\n", "%c", "") == "ab")


-- test codepoint
for i = 1, 1000 do
   assert(utf8.codepoint(E("%" .. i)) == i)
end
assert_fail(function() utf8.codepoint(E "%xD800") end, "invalid UTF%-8 code")
-- negative position too far before the string goes through luB_relat's 0 path
assert_error(function() utf8.codepoint("abc", -100) end, "out of bounds")
-- empty interval and range/error/lax paths in codepoint
assert(select('#', utf8.codepoint("abc", 3, 2)) == 0)
assert(select('#', utf8.codepoint("abc", 1, 2)) == 2)
assert(select('#', utf8.codepoint("中文", 1, -1)) == 2)
assert_error(function() utf8.codepoint("abc", 1, 100) end, "out of bounds")
assert_error(function() utf8.codepoint(utf8.char(0xD800), 1, 1) end, "invalid UTF%-8 code")
assert(utf8.codepoint(utf8.char(0xD800), 1, 1, true) == 0xD800)
-- codepoint() and codes() with lax still raise on malformed sequences, as in Lua
assert(utf8.codepoint("abc") == 97)
assert_error(function() utf8.codepoint("a\255b", 1, -1, true) end, "invalid UTF%-8 code")
do
   local t = {}
   for _, c in utf8.codes("a\237\160\128", true) do t[#t + 1] = c end
   assert(#t == 2 and t[2] == 0xD800)
   assert_error(function() for _ in utf8.codes("a\255b", true) do end end, "invalid UTF%-8 code")
end
-- the edges of the code point checks
assert(utf8.codepoint(utf8.char(0xD7FF)) == 0xD7FF and utf8.codepoint(utf8.char(0xE000)) == 0xE000)
assert_error(function() utf8.codepoint("\237\191\191") end, "invalid UTF%-8 code") -- U+DFFF
assert(utf8.codepoint(utf8.char(0x7FFFFFFF), 1, 1, true) == 0x7FFFFFFF)
assert(utf8.width(0) == 0 and utf8.lower(0) == 0 and utf8.upper(0) == 0)

-- test escape
assert_error(function() E "%{1a1}" end, "invalid escape 'a'")
assert_error(function() E "%" end, "unfinished escape")
assert_error(function() E "%xG" end, "invalid escape 'G'")
assert_error(function() E "%uA" end, "invalid escape 'A'")
assert_error(function() E "%{123" end, "unfinished escape")
assert_error(function() E "%x{}" end, "invalid escape: expected digit")
-- every documented form, including %X/%U, %{ddd} and %uddd
assert(get_codes(E "%65%{65}%u65%u{65}%U65%U{65}%x41%x{41}%X41%X{41}")
   == '65 65 65 65 65 65 65 65 65 65')
-- "%" before any other character yields that character
assert(E "%%%?%d%é" == "%?dé")
-- without brackets a number ends at the first non-digit, which is kept
assert(E "%x48i%123abc%u20AC" == "Hi{abc\20AC")
assert(E "%{65}0" == "A0")
-- README examples
assert(E "%123%u123%{123}%u{123}%xABC%x{ABC}" == "{{{{" .. utf8.char(0xABC, 0xABC))
assert(E "%%123%?%d%%u" == "%123?d%u")
-- surrogates are accepted, giving invalid UTF-8
assert(E "%xD800" == "\237\160\128")
assert(E "" == "")
assert_error(function() E "%{}" end, "invalid escape: expected digit")
assert_error(function() E "%u{" end, "unfinished escape")
assert_error(function() E "%x}" end, "invalid escape '}'")
assert_error(function() E "\255" end, "invalid UTF%-8 code")
-- escape values are limited to U+10FFFF; larger ones used to abort on an
-- assert, produce invalid UTF-8 or wrap around modulo 2^32
assert(get_codes(E "%x{10FFFF}%1114111%x{000000000041}") == '1114111 1114111 65')
-- hex digits may be lowercase
assert(get_codes(E "%x{ff}%xfe%x{aF}") == '255 254 175')
assert_error(function() E "%x{110000}" end, "escape value out of range")
assert_error(function() E "%1114112" end, "escape value out of range")
assert_error(function() E "%x{FFFFFFFF}" end, "escape value out of range")
assert_error(function() E "%2147483648" end, "escape value out of range")
assert_error(function() E "%4294967296" end, "escape value out of range")
assert_error(function() E "%x100000041" end, "escape value out of range")
-- a bad character in an escape is shown whole, or as its byte value
assert_error(function() E "%{é}" end, "invalid escape 'é'")
assert_error(function() E "%x{1中}" end, "invalid escape '中'")
assert_error(function() E "%{1\0}" end, "invalid escape '<\\0>'")
assert_error(function() E "%{1\255}" end, "invalid escape '<\\255>'")
assert_error(function() E "%u\128" end, "invalid escape '<\\128>'")
-- printable characters run from space to "~" and from U+00A0
assert_error(function() E "%{1 }" end, "invalid escape ' '")
assert_error(function() E "%{1\31}" end, "invalid escape '<\\31>'")
assert_error(function() E "%{1~}" end, "invalid escape '~'")
assert_error(function() E "%{1\127}" end, "invalid escape '<\\127>'")
assert_error(function() E "%{1\194\159}" end, "invalid escape '<\\194>'") -- U+009F
assert_error(function() E "%{1\194\160}" end, "invalid escape '\194\160'") -- U+00A0
-- %x and %u need digits at the end of the input too, as documented
for _, e in ipairs { "%x", "%X", "%u", "%U", "a%x" } do
   assert_error(function() E(e) end, "invalid escape: expected digit")
end


-- the second result of offset() is the last byte of the character, found
-- as in Lua 5.5: it never goes past the string, and only takes continuation
-- bytes
assert(select(2, utf8.offset("\255", 1)) == 1)
assert(select(2, utf8.offset("\195", 1)) == 1)
assert(select(2, utf8.offset("\228\189", 1)) == 2)
assert(select(2, utf8.offset("a\195(", 0, 2)) == 2)
assert(select(2, utf8.offset("\228\184\173b", 1)) == 3)
assert_error(function() utf8.offset("\128abc", 0) end, "initial position is a continuation byte")
assert_error(function() utf8.offset("abc", 1, 5) end, "bad argument #3 to '.-offset' %(position out of bounds%)")

-- test codes
local result = {
   [1] = 20985,
   [4] = 20984,
   [7] = 26364,
   [10] = 25171,
   [13] = 23567,
   [16] = 24618,
   [19] = 20861,
}
for _, lax in ipairs { false, true } do
   local n = 0
   for p, c in utf8.codes(s, lax) do
      assert(result[p] == c)
      n = n + 1
   end
   assert(n == 7)
end
-- like Lua's, the iterator stops on a state outside the string
do
   local f, str = utf8.codes("abcdef")
   for _, n in ipairs { -1, 6, 7, wide(2 ^ 31, 2 ^ 32, 2 ^ 32 + 3) } do
      assert(f(str, n) == nil)
   end
   assert(f(str, 0) == 1 and f(str, 3) == 4)
end
-- a string starting with a continuation byte is rejected when codes() is
-- called, as in Lua
assert_error(function() utf8.codes("\128a") end, "bad argument #1 to '.-codes' %(invalid UTF%-8 code%)")
assert_error(function() utf8.codes("\191", true) end, "invalid UTF%-8 code")
-- stray continuation bytes after a character are invalid, also with lax
for _, bad in ipairs { "a\128b", "a\195\169\169b", "\228\184\173\128\128x", "ab\191" } do
   for _, lax in ipairs { false, true } do
      assert_error(function() for _ in utf8.codes(bad, lax) do end end, "invalid UTF%-8 code")
   end
end
assert_fail(function()
   for p, c in utf8.codes(E "%xD800") do
      assert(result[p] == c)
   end
end, "invalid UTF%-8 code")


-- Test utf8.width
do
   -- Basic ASCII
   assert(utf8.width('abc') == 3)
   assert(utf8.width('') == 0)

   -- Fullwidth characters
   assert(utf8.width('你好') == 4) -- 2 CJK chars
   assert(utf8.width('こんにちは') == 10) -- 5 Japanese chars
   assert(utf8.width('Ａ') == 2) -- Fullwidth Latin A

   -- Mixed width
   assert(utf8.width('hello你好') == 9) -- 5 + 4

   -- Zero-width characters
   assert(utf8.width('नमस्ते\2') == 4) -- combining marks and a control character

   -- Ambiguous-width characters
   local amb_char = string.char(0xC2, 0xA1)       -- U+00A1 ¡ (inverted exclamation)
   assert(utf8.width(amb_char) == 1)              -- Default: single width
   assert(utf8.width(amb_char, nil, nil, 2) == 2) -- Treat as wide

   -- Code point input
   assert(utf8.width(97) == 1)     -- 'a'
   assert(utf8.width(65313) == 2)  -- 'Ａ' fullwidth A
   assert(utf8.width(0x4E2D) == 2) -- '中' CJK

   -- Unprintable characters
   assert(utf8.width(E '%x{200B}') == 0)                 -- U+200B (zero-width space)
   assert(utf8.width(E '%x{200B}', nil, nil, 1, 4) == 4) -- with custom default width
   -- non-spacing marks take no column, spacing marks do
   assert(utf8.width(0x301) == 0 and utf8.width(0xFE0F) == 0)
   assert(utf8.width(0x9BE) == 1)                  -- BENGALI VOWEL SIGN AA (Mc)
   assert(utf8.width(0x302E) == 2)                 -- HANGUL SINGLE DOT TONE MARK (Mc, wide)
   assert(utf8.width(E '%x{FF76}%x{FF9E}') == 2)   -- halfwidth KA and voiced sound mark
   -- control characters are unprintable too
   assert(utf8.width("a\tb\n") == 2 and utf8.width("\27[0m") == 3)
   assert(utf8.width(0x85, nil, 2) == 2)

   -- Ranges
   assert(utf8.width("héllo", -3) == 3 and utf8.width("héllo", 7) == 0)
   assert(utf8.width("héllo", 3, 2) == 0 and utf8.width("héllo", 1, -8) == 0)
   assert_error(function() utf8.width("héllo", 0) end, "initial position out of bounds")
   assert_error(function() utf8.width("héllo", -7) end, "initial position out of bounds")
   assert_error(function() utf8.width("héllo", 1, 7) end, "final position out of bounds")
   assert(utf8.width("你好", 1, 4) == 4) -- 好 starts at byte 4, so it counts whole
   assert_error(function() utf8.width("héllo", 3) end, "invalid UTF%-8 code")
   assert_error(function() utf8.width("a\255b") end, "invalid UTF%-8 code")
   -- surrogates and code points above U+10FFFF are invalid in strings, as in utf8.lower
   for _, bad in ipairs { "\237\160\128", "\244\144\128\128" } do
      assert_error(function() utf8.width("a" .. bad) end, "invalid UTF%-8 code")
      assert_error(function() utf8.widthindex(bad, 1) end, "invalid UTF%-8 code")
      assert_error(function() utf8.widthlimit(bad, 1) end, "invalid UTF%-8 code")
      assert_error(function() utf8.widthlimit(bad, -1) end, "invalid UTF%-8 code")
   end
   assert(utf8.width(0xD800) == 1) -- a number is a code point, as for utf8.lower

   -- Type errors
   --- @diagnostic disable-next-line: param-type-mismatch
   assert_fail(function() utf8.width(true) end,
      "number/string expected, got boolean")
   --- @diagnostic disable-next-line: param-type-mismatch
   assert_fail(function() utf8.width(nil) end,
      "number/string expected, got nil")
end

-- Test utf8.widthindex
do
   -- Basic ASCII
   local idx, off, w = utf8.widthindex("abcdef", 3)
   assert(idx == 3 and off == 1 and w == 1)

   -- Beyond end
   idx, off, w = utf8.widthindex("abcdef", 10)
   assert(idx == 6 and off == nil and w == nil) -- Past end

   -- Fullwidth characters
   idx, off, w = utf8.widthindex("你好世界", 3)
   assert(idx == 2 and off == 1 and w == 2) -- Start of 2nd char

   -- Mid-character location
   idx, off, w = utf8.widthindex("你好世界", 2)
   assert(idx == 1 and off == 2 and w == 2) -- 2nd column of 1st char

   -- Mixed width
   idx, off, w = utf8.widthindex("hi你好", 5)
   assert(idx == 4 and off == 1 and w == 2) -- Start of 2nd fullwidth char

   -- Ambiguous-width characters
   local amb_str = E "ab%x{A1}cd"                         -- "ab¡cd"
   idx, off, w = utf8.widthindex(amb_str, 3)
   assert(idx == 3 and off == 1 and w == 1)               -- At ambiguous char, default width 1

   idx, off, w = utf8.widthindex(amb_str, 3, nil, nil, 2) -- Treat ambiguous as wide
   assert(idx == 3 and off == 1 and w == 2)

   -- Edge cases
   idx, off, w = utf8.widthindex("", 1)
   assert(idx == 0 and off == nil and w == nil) -- Empty string

   idx, off, w = utf8.widthindex("abc", 0)
   assert(idx == 1 and off == 0) -- Location before start
end

-- test utf8.widthlimit
do
   -- Basic ASCII (positive limit = keep prefix)
   local pos, remain = utf8.widthlimit("abcdef", 3)
   assert(pos == 3 and remain == 0) -- Exactly 3 chars fit

   pos, remain = utf8.widthlimit("abcdef", 10)
   assert(pos == 6 and remain == 4) -- String ends, 4 width unused

   -- Negative limit (keep suffix)
   pos, remain = utf8.widthlimit("abcdef", -3)
   assert(pos == 4 and remain == 0) -- Start at 'd', consume 3 width

   pos, remain = utf8.widthlimit("abcdef", -10)
   assert(pos == 1 and remain == -4) -- Entire string fits, 4 width unused (negative!)

   -- Fullwidth characters
   pos, remain = utf8.widthlimit("你好世界", 5)
   assert(pos == 6 and remain == 1) -- 2 fullwidth chars (4 width) + 1 remain

   pos, remain = utf8.widthlimit("你好世界", -5)
   assert(pos == 7 and remain == -1) -- Last 2 chars (4 width) + 1 remain (negative!)

   -- Mixed width
   pos, remain = utf8.widthlimit("hi你好", 5)
   assert(pos == 5 and remain == 1) -- "hi你" = 4 width, 1 remain

   -- Substring range
   pos, remain = utf8.widthlimit("abcdef", 3, 2, 5)
   assert(pos == 4 and remain == 0) -- "bcd" in range [2,5], take 3 width

   pos, remain = utf8.widthlimit("你好世界", -4, 1, 7)
   assert(pos == 4 and remain == 0) -- "好世" = 4 width exactly

   -- Ambiguous-width characters
   local amb_str = E "%x{A1}%x{A1}ab"                     -- "¡¡ab"
   pos, remain = utf8.widthlimit(amb_str, 3)              -- Default: ambiwidth=1
   assert(pos == 5 and remain == 0)                       -- 2 ambiguous (2 width) + 'a' (1 width)

   pos, remain = utf8.widthlimit(amb_str, 3, nil, nil, 2) -- ambiwidth=2
   assert(pos == 2 and remain == 1)                       -- 1 ambiguous (2 width), 1 remain

   -- a negative limit uses ambiwidth too
   pos, remain = utf8.widthlimit(amb_str, -3, nil, nil, 2)
   assert(pos == 5 and remain == -1)                      -- "ab", the next "¡" is too wide
   pos, remain = utf8.widthlimit(amb_str, -4, nil, nil, 2)
   assert(pos == 3 and remain == 0)                       -- "¡ab"
   -- when the whole string fits, a mark at its start is included
   pos, remain = utf8.widthlimit(E "%x{301}abc", -10)
   assert(pos == 1 and remain == -7)

   -- Edge cases
   pos, remain = utf8.widthlimit("", 5)
   assert(pos == 0 and remain == 5) -- Empty string

   pos, remain = utf8.widthlimit("abc", 0)
   assert(pos == 0 and remain == 0) -- Zero limit

   pos, remain = utf8.widthlimit("abc", 0, 2)
   assert(pos == 1 and remain == 0) -- Zero limit in middle of string

   pos, remain = utf8.widthlimit("abc你好", -1)
   assert(pos == 10 and remain == -1) -- empty string at end, 1 width unused

   pos, remain = utf8.widthlimit("abc你好", 1, 4)
   assert(pos == 3 and remain == 1) -- Partial char at limit

   -- Out of bounds tests: i and j are arguments 3 and 4
   assert_error(function() utf8.widthlimit("abc", 0, 10, 5) end, "bad argument #3 ")
   assert_error(function() utf8.widthlimit("abc", 0, 1, 5) end, "bad argument #4 ")
   assert_error(function() utf8.widthindex("abc", 0, 10) end, "bad argument #3 ")
   assert_error(function() utf8.widthindex("abc", 0, 1, 5) end, "bad argument #4 ")
   assert_error(function() utf8.len("abc", 5) end, "bad argument #2 ")
   assert_error(function() utf8.len("abc", 1, 5) end, "bad argument #3 ")
   assert_error(function() utf8.width("abc", 5) end, "bad argument #2 ")
   assert_error(function() utf8.width("abc", 1, 4) end, "bad argument #3 ")
   assert(utf8.len("abc", 4) == 0 and utf8.width("abc", 3, 1) == 0)
   assert(utf8.width("hello", -3) == 3 and utf8.len("abc", -2, -1) == 2)
end

-- zero-width characters stay with the character before them
do
   local function cut(s, limit)
      local pos, remain = utf8.widthlimit(s, limit)
      return limit >= 0 and s:sub(1, pos) or s:sub(pos), remain
   end
   local function check(s, limit, kept, remain)
      local k, r = cut(E(s), limit)
      assert(k == E(kept) and r == remain)
   end
   check("cafe%x{301} ok", 4, "cafe%x{301}", 0)
   check("cafe%x{301}%x{302}x", 4, "cafe%x{301}%x{302}", 0)
   check("ab%x{301}", 2, "ab%x{301}", 0)
   check("%x{301}abc", 0, "%x{301}", 0)
   check("a%x{4E2D}%x{301}", 2, "a", 1)
   check("a%x{4E2D}%x{301}", -1, "", -1)
   check("x%x{FF21}%x{301}%x{302}", -1, "", -1)
   check("x%x{301}y%x{301}", -1, "y%x{301}", 0)
   check("a%x{4E2D}%x{301}", -2, "%x{4E2D}%x{301}", 0)
end

-- README examples of the width functions
do
   assert(utf8.width("hello") == 5 and utf8.width("你好") == 4)
   assert(utf8.width("hello world", 1, 5) == 5 and utf8.width(0x4E2D) == 2)
   local idx, offset, width = utf8.widthindex("你好world", 3)
   assert(idx == 2 and offset == 1 and width == 2)
   idx, offset, width = utf8.widthindex("你好world", 4)
   assert(idx == 2 and offset == 2 and width == 2)
   local function limit(...)
      local pos, remain = utf8.widthlimit(...)
      return pos .. "," .. remain
   end
   assert(limit("hello world", 5) == "5,0")
   assert(limit("/path/to/file.lua", -8) == "10,0")
   assert(limit("world你好", 6) == "5,1")
   assert(limit("你好world", 3, 1, 11) == "3,1")
   local s = "a\226\148\128b" -- U+2500 has ambiguous width
   assert(utf8.width(s, 1, #s, 2, 1) == 4 and utf8.width(s, 1, #s, 1, 1) == 3)
end

-- widthindex counts characters from byte position i, and returns only idx
-- when the string is narrower than width
assert(utf8.widthindex("你好world", 3, 4) == 2)
assert(utf8.widthindex("你好world", 3, 7) == 3)
assert(utf8.widthindex("abcdef", 10, 1, 3) == 3) -- j ends the string early
assert(utf8.widthindex("abcdef", 10) == 6 and select('#', utf8.widthindex("abcdef", 10)) == 1)
assert(select('#', utf8.widthindex("abcdef", 6)) == 3)

-- code point arguments of utf8.width must be integers from 0 to 0x10FFFF
-- (Lua 5.1 and 5.2 truncate fractions)
for _, bad in ipairs { -1, 0x110000, math.type and 0x4E2D + 0.5 or -2, wide(2 ^ 32 + 0x4E2D) } do
   assert(not pcall(utf8.width, bad))
end
assert(utf8.width(0x10FFFF) == 1 and utf8.width(0x4E2D) == 2)

-- the most negative limit keeps the whole string
if math.mininteger then
   local pos, remain = utf8.widthlimit("你好", math.mininteger)
   assert(pos == 1 and remain == math.mininteger + 4)
end

-- ambiwidth and default must not be negative
do
   local shy = "\194\173" -- U+00AD gets the default width
   --- @diagnostic disable-next-line: param-type-mismatch
   assert_error(function() utf8.width(shy, 1, -1, -1) end, "bad argument #4 ")
   assert_error(function() utf8.width(shy, 1, -1, 1, -1) end, "bad argument #5 ")
   assert_error(function() utf8.width(0xAD, 1, -1) end, "bad argument #3 ")
   --- @diagnostic disable-next-line: param-type-mismatch
   assert_error(function() utf8.widthindex(shy, 1, 1, -1, -2) end, "bad argument #5 ")
   assert_error(function() utf8.widthlimit(shy, -5, 1, -1, 1, math.mininteger or -1) end,
      "bad argument #6 ")
   assert(utf8.width(shy, 1, -1, 1, 0) == 0)
end

-- widths, ambiwidth and default are not narrowed to 32 bits
if int64 then
   local shy = "\194\173" -- U+00AD gets the default width
   assert(utf8.widthindex("abc", 2 ^ 32 + 1) == 3)
   assert(select('#', utf8.widthindex("abc", 2 ^ 32 + 1)) == 1)
   assert(utf8.width(shy, 1, -1, 1, 2 ^ 32 + 1) == 2 ^ 32 + 1)
   assert(utf8.width(shy:rep(4), 1, -1, 1, 2 ^ 30) == 2 ^ 32)
   assert(utf8.width(0xAD, 1, 2 ^ 32 + 1) == 2 ^ 32 + 1)
   assert(utf8.widthlimit(shy:rep(4), 2 ^ 31, 1, -1, 1, 2 ^ 32 + 1) == 0)
end

-- test patterns
assert_fail(function() utf8.gsub("a", ".", function() return {} end) end,
   "invalid replacement value %(a table%)")
assert_fail(function() utf8.gsub("a", ".", "%z") end,
   "invalid use of '%%' in replacement string")
assert(utf8.gsub("a一", "一", 42) == "a42") -- a number replacement is a string
-- only ASCII digits refer to captures, as in Lua
for _, d in ipairs { "\217\161", "\239\188\145" } do -- U+0661, U+FF11
   assert_error(function() utf8.gsub("a", "(a)", "%" .. d) end,
      "invalid use of '%%' in replacement string")
end
assert(utf8.find("abcabc", "ab", -10) == 1)
-- init before the subject start is clamped to 1, like string.find
do
   local s, e = utf8.find("abcabc", "a.", -10)
   assert(s == 1 and e == 2)
   s, e = utf8.find("ab", "x*", -3)
   assert(s == 1 and e == 0)
   s, e = utf8.find("ГГ", "^(.-)", -5)
   assert(s == 1 and e == 0)
end

-- test charpattern
do
   local subj, n = "school=школа", 0
   for c in string.gmatch(subj, utf8.charpattern) do n = n + 1 end
   assert(n == utf8.len(subj))
   -- as in Lua 5.4 and later, lead bytes go up to 0xFD (six-byte sequences)
   local function split(s)
      local t = {}
      for c in string.gmatch(s, utf8.charpattern) do t[#t + 1] = #c end
      return table.concat(t, " ")
   end
   assert(split("a\245\128\128\128b") == "1 4 1")
   assert(split("\253\191\191\191\191\191\0") == "6 1")
   assert(split("\128\193\254\255") == "")
   if _VERSION >= "Lua 5.4" then assert(utf8.charpattern == _G.utf8.charpattern) end
   -- this module's pattern functions read patterns as UTF-8, so they reject it
   assert_error(function() utf8.find("abc", utf8.charpattern) end, "invalid UTF%-8 code")
end

-- test version
assert(utf8.version:match "^%d+%.%d+%.%d+$")


-- test isvalid
local good_strings = {
   '',
   'A',
   'abcdefghijklmnopqrstuvwxyz',
   "``",
   "@",
   'नमस्ते',
   '中国',
   '日本語０１２３４５６７８９０。',
   'ひらがな',
   'Καλημέρα',
   'АБВГ',
   '⡌⠁⠧⠑ ⠼',
   '∑ f(i)',
   'Οὐχὶ ταὐτὰ παρίσταταί μοι γιγνώσκειν, ὦ ἄνδρες ᾿Αθηναῖοι, ὅταν τ᾿ εἰς τὰ πράγματα ἀποβλέψω καὶ ὅταν πρὸς τοὺς',
   'ABCDEFGHIJKLMNOPQRSTUVWXYZ /0123456789 abcdefghijklmnopqrstuvwxyz £©µÀÆÖÞßéöÿАБВГДабвгд∀∂∈ℝ∧∪≡∞ ↑↗↨↻⇣',
   'გთხოვთ ახლავე გაიაროთ რეგისტრაცია Unicode-ის მეათე საერთაშორისო კონფერენციაზე დასასწრებად, რომელიც გაიმართება 10-12 მარტს',
   '\000' -- NUL is valid in UTF-8
}

for _, good in ipairs(good_strings) do
   assert(utf8.isvalid(good))
end

assert(not utf8.isvalid("\255")) -- illegal byte 0xFF
assert(not utf8.isvalid("abc\254def")) -- illegal byte 0xFE
assert(not utf8.isvalid("\245\128\128\128")) -- illegal byte 0xF5
-- the shortest sequences that are not overlong, and the last code point
assert(utf8.isvalid("\224\160\128") and not utf8.isvalid("\224\159\191"))         -- U+0800
assert(utf8.isvalid("\240\144\128\128") and not utf8.isvalid("\240\143\191\191")) -- U+10000
assert(utf8.isvalid("\244\143\191\191"))                                          -- U+10FFFF

assert(not utf8.isvalid("123 \223")) -- truncated code unit 0xDF
assert(not utf8.isvalid("123 \239\191")) -- truncated code unit 0xEF BF
assert(not utf8.isvalid("123 \240\191")) -- truncated code unit 0xF0 BF
assert(not utf8.isvalid("123 \240\191\191")) -- truncated code unit 0xF0 BF BF

assert(not utf8.isvalid('\223ABC')) -- code unit 0xDF ended too soon and went to ASCII
assert(not utf8.isvalid('\239\191ABC')) -- code unit 0xEF BF ended too soon and went to ASCII
assert(not utf8.isvalid('\240\191ABC')) -- code unit 0xF0 BF ended too soon and went to ASCII
assert(not utf8.isvalid('\240\191\191ABC')) -- code unit 0xF0 BF BF ended too soon and went to ASCII

assert(not utf8.isvalid('\223中')) -- code unit 0xDF ended too soon and went to another multi-byte char
assert(not utf8.isvalid('\239\191中')) -- code unit 0xEF BF ended too soon and went to another multi-byte char
assert(not utf8.isvalid('\240\191中')) -- code unit 0xF0 BF ended too soon and went to another multi-byte char
assert(not utf8.isvalid('\240\191\191中')) -- code unit 0xF0 BF BF ended too soon and went to another multi-byte char

assert(utf8.isvalid('\237\159\191')) -- U+D7FF is valid
assert(not utf8.isvalid('\237\160\128')) -- U+D800; reserved for UTF-16 surrogate
assert(not utf8.isvalid('\237\175\191')) -- U+DBFF; reserved for UTF-16 surrogate
assert(not utf8.isvalid('\237\191\191')) -- U+DFFF; reserved for UTF-16 surrogate
assert(utf8.isvalid('\238\128\128')) -- U+E000 is valid

assert(utf8.isvalid('\244\143\191\191')) -- U+10FFFF is valid
assert(not utf8.isvalid('\244\144\128\128')) -- U+110000 is not valid
assert(not utf8.isvalid('\247\191\191\191')) -- U+1FFFFF is not valid

assert(not utf8.isvalid('\128')) -- continuation byte outside a multi-byte char
assert(not utf8.isvalid('A\128A')) -- continuation byte outside a multi-byte char
assert(not utf8.isvalid('中\128')) -- continuation byte outside a multi-byte char

assert(not utf8.isvalid('\193\191')) -- overlong code unit
assert(not utf8.isvalid('\224\159\191')) -- overlong code unit
assert(not utf8.isvalid('\240\143\191\191')) -- overlong code unit

-- test clean
local cleaned, was_clean

for _, good in ipairs(good_strings) do
   cleaned, was_clean = utf8.clean(good)
   assert(cleaned == good)
   assert(was_clean)
end

cleaned, was_clean = utf8.clean('A\128A')
assert(cleaned == 'A�A')
assert(not was_clean)

cleaned, was_clean = utf8.clean('\128')
assert(cleaned == '�')
assert(not was_clean)

cleaned, was_clean = utf8.clean('1\193\1912\224\159\1913\240\143\191\191', '???')
assert(cleaned == '1???2???3???')
assert(not was_clean)

cleaned, was_clean = utf8.clean('\237\160\128\237\175\191\237\191\191')
assert(cleaned == '�') -- an entire sequence of bad bytes just gets replaced with one replacement char
assert(not was_clean)

cleaned, was_clean = utf8.clean('123 \223', '')
assert(cleaned == '123 ')
assert(not was_clean)

cleaned, was_clean = utf8.clean('\239\191中', '')
assert(cleaned == '中')
assert(not was_clean)

assert_error(function() utf8.clean('abc', '\255') end, "replacement string must be valid UTF%-8")


-- test invalidoffset
for _, good in ipairs(good_strings) do
   assert(utf8.invalidoffset(good) == nil)
end
assert(utf8.invalidoffset("你好\255world") == 7)
assert(utf8.invalidoffset("你好", 2) == 2)
assert(utf8.invalidoffset("你好", -1) == 6)

assert(utf8.invalidoffset("\255") == 1)
assert(utf8.invalidoffset("\240\128\128\128") == 1) -- overlong 4-byte
assert(utf8.invalidoffset("\244\144\128\128") == 1) -- > U+10FFFF
assert(utf8.invalidoffset("\255", 0) == 1)
assert(utf8.invalidoffset("\255", 1) == 1)
assert(utf8.invalidoffset("\255", 2) == nil)
assert(utf8.invalidoffset("\255", -1) == 1)
assert(utf8.invalidoffset("\255", -2) == 1)
assert(utf8.invalidoffset("\255", -3) == 1)

assert(utf8.invalidoffset("abc\254def") == 4)
assert(utf8.invalidoffset("abc\254def", 0) == 4)
assert(utf8.invalidoffset("abc\254def", 1) == 4)
assert(utf8.invalidoffset("abc\254def", 2) == 4)
assert(utf8.invalidoffset("abc\254def", 3) == 4)
assert(utf8.invalidoffset("abc\254def", 4) == 4)
assert(utf8.invalidoffset("abc\254def", 5) == nil)
assert(utf8.invalidoffset("abc\254def", 6) == nil)
assert(utf8.invalidoffset("abc\254def", -1) == nil)
assert(utf8.invalidoffset("abc\254def", -2) == nil)
assert(utf8.invalidoffset("abc\254def", -3) == nil)
assert(utf8.invalidoffset("abc\254def", -4) == 4)
assert(utf8.invalidoffset("abc\254def", -5) == 4)
for _, i in ipairs { 8, 1000, wide(2 ^ 32 + 1, math.maxinteger or (2 ^ 53)) } do
   assert(utf8.invalidoffset("abc\254def", i) == nil)
end

assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 0) == 1)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 1) == 1)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 2) == 2)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 3) == 3)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 4) == 4)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 5) == 5)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', 6) == 6)
assert(utf8.invalidoffset('\237\160\128\237\175\191\237\191\191', -1) == 9)


local function parse_codepoints(s)
   local list = {}
   for hex in s:gmatch("%w+") do
      list[#list + 1] = tonumber(hex, 16)
   end
   return utf8.char(unpack(list))
end

-- This is an official set of test cases for Unicode normalization
-- Provided by the Unicode Consortium
local normalization_test_cases = {}
-- the Unicode test files sit next to this script
local dir = arg and arg[0]:match "^(.*[/\\])" or ""
-- and must be for the Unicode version that unidata.h was generated from
local function unicode_version(name, pattern)
   local vf = assert(io.open(dir .. name, 'r'))
   local v = vf:read(200):match(pattern)
   vf:close()
   return v
end
local ucd_version = assert(unicode_version('unidata.h', "from Unicode (%d+%.%d+%.%d+)"))
for _, name in ipairs { 'NormalizationTest', 'GraphemeBreakTest' } do
   local v = unicode_version(name .. '.txt', "^# " .. name .. "%-(%d+%.%d+%.%d+)%.txt")
   assert(v == ucd_version, name .. ".txt is for Unicode " .. tostring(v) .. ", unidata.h for " .. ucd_version)
end
local f = assert(io.open(dir .. 'NormalizationTest.txt', 'r'))
local eof = false -- the Unicode test files end with "# EOF"
for line in f:lines() do
   eof = line == "# EOF"
   if not line:match("^#") and not line:match("^@") then
      local src, nfc, nfd = line:match "([%w%s]+);([%w%s]+);([%w%s]+)"
      table.insert(normalization_test_cases,
         { src = parse_codepoints(src), nfc = parse_codepoints(nfc), nfd = parse_codepoints(nfd) })
   end
end
f:close()
assert(eof and #normalization_test_cases > 0, "NormalizationTest.txt is incomplete")


-- test isnfc
for _, case in ipairs(normalization_test_cases) do
   assert(utf8.isnfc(case.nfc))
   if case.src ~= case.nfc then
      assert(not utf8.isnfc(case.src))
   end
   if case.nfd ~= case.nfc and case.nfd ~= case.src then
      assert(not utf8.isnfc(case.nfd))
   end
end

-- Regression tests:
-- Although U+1100-115F are all leading Jamo (Korean characters), for some reason,
-- the normalization algorithm only combines U+1100-1112 with a following vowel Jamo
assert(utf8.isnfc("\225\133\133\225\133\163"))
-- In certain cases, we did not properly check if a combining mark was blocked from
-- combining with the preceding starter codepoint (by another combining mark with
-- the same canonicalization class)
assert(utf8.isnfc("\196\148\204\162\204\167"))
-- It is possible that a codepoint which is composed from a starter and combining mark
-- might be decomposed, then the resulting starter might be decomposed AGAIN, then
-- those two resulting combining marks might be reordered with a following combining
-- mark
assert(not utf8.isnfc("\199\154\204\164"))

-- test normalize_nfc
-- The second result tells whether the input already was NFC, so it must agree
-- with isnfc() for every case, including the ones that need no conversion.
for _, case in ipairs(normalization_test_cases) do
   local result, was_nfc = utf8.normalize_nfc(case.src)
   assert(result == case.nfc)
   assert(was_nfc == utf8.isnfc(case.src))
   result, was_nfc = utf8.normalize_nfc(case.nfc)
   assert(result == case.nfc)
   assert(was_nfc and utf8.isnfc(case.nfc))
   result, was_nfc = utf8.normalize_nfc(case.nfd)
   assert(result == case.nfc)
   assert(was_nfc == utf8.isnfc(case.nfd))
end

-- Regression tests:
-- Marks of the same class keep their order when the marks are sorted:
-- U+0316 and U+0317 (class 220) move before U+0301, U+0300 and U+0302 (230)
assert(utf8.normalize_nfc("x" .. utf8.char(0x301, 0x316, 0x300, 0x302, 0x317)) ==
   "x" .. utf8.char(0x316, 0x317, 0x301, 0x300, 0x302))
-- Long series of combining marks; these need to be sorted in canonical order
assert(utf8.normalize_nfc("\215\129\215\133\215\133\215\129\215\129\215\129\215\129\215\129\215\129") ==
   "\215\129\215\129\215\129\215\129\215\129\215\129\215\129\215\133\215\133")
-- After converting combining marks to standard codepoints, it is possible their canonicalization class may change
-- If so, make sure they are still put in the correct order
assert(utf8.normalize_nfc("\200\135\204\163\204\169") == "\225\186\185\204\169\204\145")
-- This test case caused an out-of-bounds read where my code tried to sort an empty array
assert(utf8.normalize_nfc("\225\190\129\204\129") == "\225\190\133")
-- After converting one codepoint to two, as required by the NFC normalization tables,
-- if the 2nd resulting codepoint is a combining mark, we have to be ready to re-order
-- it with any following combining marks
assert(utf8.normalize_nfc("\224\165\152\204\184") == "\224\164\149\204\184\224\164\188")
-- It can also happen that a codepoint converts to a starter followed by TWO combining marks,
-- and we must be able to reorder BOTH of those combining marks with a following combining mark
assert(utf8.normalize_nfc("\239\172\172\204\184") == "\215\169\204\184\214\188\215\129")
-- It can even happen that a deprecated 'starter' codepoint (canonicalization class = 0)
-- can convert to 'combining mark' codepoints (canonicalization class != 0)
assert(utf8.normalize_nfc("\223\179\224\189\179") == "\224\189\177\224\189\178\223\179")
-- In certain cases, we did not properly check if a combining mark was blocked from
-- combining with the preceding starter codepoint (by another combining mark with
-- the same canonicalization class)
assert(utf8.normalize_nfc("\196\148\204\162\204\167") == "\196\148\204\162\204\167")
assert(utf8.normalize_nfc("\200\148\204\160\204\148\204\164") == "\200\148\204\160\204\164\204\148")
-- It is possible that a codepoint which is composed from a starter and combining mark
-- might be decomposed, then the resulting starter might be decomposed AGAIN, then
-- those two resulting combining marks might be reordered with a following combining
-- mark
assert(utf8.normalize_nfc("\199\154\204\164") == "\225\185\179\204\136\204\140")
-- When a codepoint decomposes to a starter followed by 2 combining marks, we need to
-- make sure those combining marks are in the right order with any following ones
assert(utf8.normalize_nfc("\199\160\205\129\204\168") == "\196\132\204\135\204\132\204\129")
-- Fixing another issue with ordering of combining marks after a codepoint decomposes
-- to a starter followed by 1 or 2 combining marks:
assert(utf8.normalize_nfc("\199\155\204\155\204\131\204\155") == "\198\175\204\155\204\136\204\128\204\131")
-- Long runs of out-of-order marks outgrow the fixed-size vector
assert(utf8.normalize_nfc("x" .. ("\204\129\204\150"):rep(40)) ==
   "x" .. ("\204\150"):rep(40) .. ("\204\129"):rep(40))
-- Each U+0344 becomes U+0308 U+0301; long runs used to take quadratic time
assert(utf8.normalize_nfc("x" .. ("\205\132"):rep(1000)) ==
   "\225\186\141\204\129" .. ("\204\136\204\129"):rep(999))
-- Unassigned code points inside a run of combining marks (U+1E007, U+1136D)
-- have class 0, so normalize_nfc must not reorder marks around them
for _, cp in ipairs { 0x1E007, 0x1136D } do
   local s = utf8.char(0x61, cp, 0x316)
   assert(utf8.isnfc(s) and utf8.normalize_nfc(s) == s)
end
-- Invalid UTF-8 after the first non-NFC character used to abort normalize_nfc
-- on an assert (isnfc stops at that character, so it need not notice)
for _, s in ipairs { "a\204\129\255", "a\204\129b\128", "a\204\129\237\160\128",
   "a\204\129\225\136", "x" .. ("\204\129\204\150"):rep(20) .. "\255" } do
   assert_error(function() utf8.normalize_nfc(s) end, "not valid UTF%-8")
end

-- Regression tests: characters with NFC_QC=Maybe (Unicode 17.0).  They are
-- already NFC on their own, so they must only be decomposed when the context
-- recomposes them, and must never be reported as "not NFC" in isolation.
local maybe_cps = { 0x113C5, 0x113C7, 0x113C8, 0x16121, 0x16122, 0x16123,
   0x16124, 0x16125, 0x16126, 0x16127, 0x16128, 0x16D68 }
for _, cp in ipairs(maybe_cps) do
   local s = utf8.char(cp)
   local nfc_result, nfc_was = utf8.normalize_nfc(s)
   assert(utf8.isnfc(s))
   assert(nfc_result == s)
   assert(nfc_was) -- must not claim that the input was not NFC
end
-- A preceding starter may combine with the first decomposition piece ...
assert(utf8.normalize_nfc(utf8.char(0x1611E, 0x16123)) == utf8.char(0x16126))
assert(utf8.normalize_nfc(utf8.char(0x1138B, 0x113C5)) == utf8.char(0x1138E, 0x113C2))
-- ... and then the remaining piece becomes a starter of its own
assert(utf8.normalize_nfc(utf8.char(0x113C2, 0x113C5)) == utf8.char(0x113C5, 0x113C2))
assert(utf8.normalize_nfc(utf8.char(0x1611E, 0x16121)) == utf8.char(0x16121, 0x1611E))
-- The first piece of U+16126 is U+16121, so the decomposition is recursive
assert(utf8.normalize_nfc(utf8.char(0x1611E, 0x16126)) == utf8.char(0x16121, 0x16123))
assert(not utf8.isnfc(utf8.char(0x1611E, 0x16123)))
-- NFC_QC=N characters must still be decomposed
assert(utf8.normalize_nfc(utf8.char(0x0F43)) == utf8.char(0x0F42, 0x0FB7))
assert(not utf8.isnfc(utf8.char(0x0F43)))
-- The second result of normalize_nfc must describe the actual input
local nfc_result, nfc_was = utf8.normalize_nfc(utf8.char(0x61, 0x301))
assert(nfc_result == utf8.char(0xE1))
assert(not nfc_was)
nfc_result, nfc_was = utf8.normalize_nfc("abc")
assert(nfc_result == "abc")
assert(nfc_was)


-- Official set of test cases for grapheme cluster segmentation, provided by Unicode Consortium
local grapheme_test_cases = {}
f = assert(io.open(dir .. 'GraphemeBreakTest.txt', 'r'))
for line in f:lines() do
   eof = line == "# EOF"
   if not line:match("^#") and not line:match("^@") then
      local line = line
      line = line:gsub("#.*", "")
      line = line:gsub("^%s*÷%s*", "")
      line = line:gsub("%s*÷%s*$", "")
      local clusters = { "" }
      for str in line:gmatch("%S+") do
         if str == '×' then
            -- do nothing
         elseif str == '÷' then
            table.insert(clusters, "") -- start a new cluster
         else
            clusters[#clusters] = clusters[#clusters] .. utf8.char(tonumber(str, 16))
         end
      end
      table.insert(grapheme_test_cases, { str = table.concat(clusters), clusters = clusters })
   end
end
f:close()
assert(eof and #grapheme_test_cases > 0, "GraphemeBreakTest.txt is incomplete")


-- test grapheme_indices
for i, case in ipairs(grapheme_test_cases) do
   local actual_clusters = {}
   for start, stop in utf8.grapheme_indices(case.str) do
      table.insert(actual_clusters, case.str:sub(start, stop))
   end
   if #actual_clusters ~= #case.clusters then
      local err = ("grapheme_indices failed: case#%d: str=<%s> count=%d got=%d"):format(
         i, case.str, #case.clusters, #actual_clusters)
      error(err)
   end
   for i, cluster in ipairs(case.clusters) do
      assert(actual_clusters[i] == cluster)
   end
end

-- try iterating over grapheme clusters in a substring
local clusters = {}
for a, b in utf8.grapheme_indices('ひらがな', 4, 9) do
   table.insert(clusters, a)
   table.insert(clusters, b)
end
for idx, value in ipairs({ 4, 6, 7, 9 }) do
   assert(clusters[idx] == value)
end

-- try private use codepoint followed by a combining character
clusters = {}
for a, b in utf8.grapheme_indices('\239\128\128\204\154') do
   table.insert(clusters, a)
   table.insert(clusters, b)
end
for idx, value in ipairs({ 1, 5 }) do
   assert(clusters[idx] == value)
end

-- ZWJ after a pictographic but followed by a non-pictographic: the
-- luG_zwj probe enters its body and then falls through to GS_BIND
clusters = {}
for a, b in utf8.grapheme_indices('\240\159\146\169\226\128\141a') do
   table.insert(clusters, a)
   table.insert(clusters, b)
end
for idx, value in ipairs({ 1, 7, 8, 8 }) do
   assert(clusters[idx] == value)
end

-- regional indicators U+1F1E6 to U+1F1FF pair up into flags
do
   local function flags(...)
      local t = {}
      for a, b in utf8.grapheme_indices(utf8.char(...)) do t[#t + 1] = a .. "-" .. b end
      return table.concat(t, " ")
   end
   assert(flags(0x1F1FF, 0x1F1FC, 0x1F1E6, 0x1F1E8) == "1-8 9-16")
   assert(flags(0x1F1E6, 0x1F1FF, 0x1F1E6) == "1-8 9-12")
end

-- an emoji modifier, U+1F3FB to U+1F3FF, between a pictographic and a ZWJ
-- does not break the emoji sequence; U+1F3FA is a pictographic of its own
do
   local function clusters(m)
      local t = {}
      for a, b in utf8.grapheme_indices(utf8.char(0x2764, 0xFE0F, m, 0x200D, 0x1F400)) do
         t[#t + 1] = a .. "-" .. b
      end
      return table.concat(t, " ")
   end
   assert(clusters(0x1F3FB) == "1-17" and clusters(0x1F3FF) == "1-17")
   assert(clusters(0x1F3FA) == "1-6 7-17")
end

-- pictographic + skin-tone modifier exercises luG_extendscan
clusters = {}
for a, b in utf8.grapheme_indices('\240\159\146\169\240\159\143\187') do
   table.insert(clusters, a)
   table.insert(clusters, b)
end
for idx, value in ipairs({ 1, 8 }) do
   assert(clusters[idx] == value)
end

-- pictographic + modifier + ZWJ + non-pictographic: luG_extendscan
-- sees a ZWJ whose following codepoint is not pictographic
clusters = {}
for a, b in utf8.grapheme_indices('\240\159\146\169\240\159\143\187\226\128\141a') do
   table.insert(clusters, a)
   table.insert(clusters, b)
end
for idx, value in ipairs({ 1, 11, 12, 12 }) do
   assert(clusters[idx] == value)
end

-- regional indicator pair stays in one cluster
clusters = {}
for a, b in utf8.grapheme_indices('\240\159\135\169\240\159\135\170') do
   table.insert(clusters, a)
   table.insert(clusters, b)
end
for idx, value in ipairs({ 1, 8 }) do
   assert(clusters[idx] == value)
end

-- the clusters of s[i..j] as "from-to" pairs
local function bounds(s, i, j)
   local t = {}
   for a, b in utf8.grapheme_indices(s, i, j) do t[#t + 1] = a .. "-" .. b end
   return table.concat(t, " ")
end

-- GB9c: a ZWJ right after the consonant does not end the conjunct
-- (U+0915 U+200D U+094D U+0924)
assert(bounds("\224\164\149\226\128\141\224\165\141\224\164\164") == "1-12")

-- no cluster extends past j, and i and j must be on character boundaries
local e_acute = "e\204\129x" -- e, U+0301, x
assert(bounds(e_acute, 1, 1) == "1-1" and bounds(e_acute, 1, 3) == "1-3")
assert(bounds(e_acute, 2, 4) == "2-3 4-4" and bounds(e_acute) == "1-3 4-4")
assert(bounds(e_acute, 3, 2) == "" and bounds(e_acute, 5) == "")
assert_error(function() utf8.grapheme_indices(e_acute, 3) end,
   "bad argument #2 .-initial position is a continuation byte")
assert_error(function() utf8.grapheme_indices("\228\189\160\229\165\189", 1, 2) end,
   "bad argument #3 .-final position is inside a character")
-- invalid UTF-8 inside the range raises during iteration
local it = utf8.grapheme_indices("ab\255")
assert(it() == 1)
assert_error(it, "invalid UTF%-8 code")


print "OK"

-- cc: run='lua -- $input'
