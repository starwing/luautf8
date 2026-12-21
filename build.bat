cl /nologo /W3 /D_CRT_SECURE_NO_DEPRECATE ^
    /MT /GS- /GL /O2 /DNDEBUG ^
		/I C:\Devel\Lua55\include /DLUA_BUILD_AS_DLL C:\Devel\Lua55\lib\lua55.lib ^
		/LD lutf8lib.c ^
		/Felua-utf8.dll

