local utf8 = require 'lua-utf8'
print('testing utf8 library')

-- integers reach C as 32-bit ints on 32-bit Lua 5.1 and LuaJIT
local _no32 = select(2, pcall(utf8.width, 0xAD, 1, 2 ^ 31)) ~= 2 ^ 31

assert(utf8.sub("123456789", 2, 4) == "234")
assert(utf8.sub("123456789", 7) == "789")
assert(utf8.sub("123456789", 7, 6) == "")
assert(utf8.sub("123456789", 7, 7) == "7")
assert(utf8.sub("123456789", 0, 0) == "")
assert(utf8.sub("123456789", -10, 10) == "123456789")
assert(utf8.sub("123456789", 1, 9) == "123456789")
assert(utf8.sub("123456789", -10, -20) == "")
assert(utf8.sub("123456789", -1) == "9")
assert(utf8.sub("123456789", -4) == "6789")
assert(utf8.sub("123456789", -6, -4) == "456")
if not _no32 then
   assert(utf8.sub("123456789", -2 ^ 31, -4) == "123456")
   assert(utf8.sub("123456789", -2 ^ 31, 2 ^ 31 - 1) == "123456789")
   assert(utf8.sub("123456789", -2 ^ 31, -2 ^ 31) == "")
end
assert(utf8.sub("\000123456789", 3, 5) == "234")
assert(utf8.sub("\000123456789", 8) == "789")
print('+')

assert(utf8.find("123456789", "345") == 3)
local a, b = utf8.find("123456789", "345")
assert(a and b and utf8.sub("123456789", a, b) == "345")
assert(utf8.find("1234567890123456789", "345", 3) == 3)
assert(utf8.find("1234567890123456789", "345", 4) == 13)
assert(utf8.find("1234567890123456789", "346", 4) == nil)
assert(utf8.find("1234567890123456789", ".45", -9) == 13)
assert(utf8.find("abcdefg", "\0", 5, true) == nil)
assert(utf8.find("", "") == 1)
assert(utf8.find("", "", 1) == 1)
assert(not utf8.find("", "", 2))
assert(utf8.find('', 'aaa', 1) == nil)
assert(utf8.find('alo(.)alo', '(.)', 1, true) == 4)
assert(utf8.find('ä(.)ö', '(.)', 1, true) == 2)
print('+')

assert(utf8.len("") == 0)
assert(utf8.len("\0\0\0") == 3)
assert(utf8.len("1234567890") == 10)

local E = utf8.escape
assert(utf8.byte("a") == 97)
assert(utf8.byte(E "%228") > 127)
assert(utf8.byte(utf8.char(255)) == 255)
assert(utf8.byte(utf8.char(0)) == 0)
assert(utf8.byte("\0") == 0)
assert(utf8.byte("\0\0alo\0x", -1) == string.byte('x'))
assert(utf8.byte("ba", 2) == 97)
assert(utf8.byte("\n\n", 2, -1) == 10)
assert(utf8.byte("\n\n", 2, 2) == 10)
assert(utf8.byte("") == nil)
assert(utf8.byte("hi", -3) == nil)
assert(utf8.byte("hi", 3) == nil)
assert(utf8.byte("hi", 9, 10) == nil)
assert(utf8.byte("hi", 2, 1) == nil)
assert(utf8.char() == "")
assert(utf8.char(0, 255, 0) == utf8.escape "%0%255%0")
assert(utf8.char(0, utf8.byte(E "%228"), 0) == E "%0%xe4%0")
assert(utf8.char(utf8.byte(E "%228l\0髐", 1, -1)) == E "%xe4l\0髐")
assert(utf8.char(utf8.byte(E "%228l\0髐", 1, 0)) == "")
assert(utf8.char(utf8.byte(E "%228l\0髐", -10, 100)) == E "%xe4l\0髐")
print('+')

assert(utf8.upper("ab\0c") == "AB\0C")
assert(utf8.lower("\0ABCc%$") == "\0abcc%$")
-- U+0101 is inside a step-2 lower mapping range but not on a mapped step
assert(utf8.lower("\196\129") == "\196\129")
assert(utf8.title("hello") == "HELLO")
assert(utf8.title(97) == 65)
assert(utf8.fold("HeLLo") == "hello")
assert(utf8.fold(65) == 97)
-- code point arguments must be integers from 0 to 0x10FFFF
for _, f in ipairs { utf8.lower, utf8.upper, utf8.title, utf8.fold } do
   assert(f(0x10FFFF) == 0x10FFFF)
   for _, bad in ipairs { -1, 0x110000 } do
      assert(not pcall(f, bad))
   end
   if not _no32 then
      assert(not pcall(f, 2 ^ 32 + 0x61) and not pcall(f, math.maxinteger or (2 ^ 53)))
   end
   if math.type then assert(not pcall(f, 97.5)) end -- 5.1 truncates floats
end
assert(utf8.upper(97.0) == 65)
-- encoded surrogates and code points above U+10FFFF are invalid UTF-8, as
-- for utf8.len and utf8.codepoint
for _, f in ipairs { utf8.lower, utf8.upper, utf8.title, utf8.fold } do
   for _, bad in ipairs { "a\237\160\128", "\244\144\128\128", "\248\191\191\191\191" } do
      local ok, err = pcall(f, bad)
      assert(not ok and err:match "invalid UTF%-8 code")
   end
end

assert(utf8.reverse "" == "")
assert(utf8.reverse "\0\1\2\3" == "\3\2\1\0")
assert(utf8.reverse "\0001234" == "4321\0")

for i = 0, 30 do assert(utf8.len(string.rep('a', i)) == i) end

print('+')


print('OK')
