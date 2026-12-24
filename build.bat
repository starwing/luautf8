@rem Set LUA_DIR and LUA_LIBNAME to build against another Lua installation
setlocal
if not defined LUA_DIR set LUA_DIR=C:\Devel\Lua55
if not defined LUA_LIBNAME set LUA_LIBNAME=lua55.lib
cl /nologo /W3 /D_CRT_SECURE_NO_DEPRECATE ^
    /MT /GS- /GL /O2 /DNDEBUG ^
		/I "%LUA_DIR%\include" /DLUA_BUILD_AS_DLL "%LUA_DIR%\lib\%LUA_LIBNAME%" ^
		/LD lutf8lib.c ^
		/Felua-utf8.dll

