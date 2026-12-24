# Build the lua-utf8 shared library and run the test suites.
# Usage: just            build and run the three test suites
#        just build      build only
#        just fmt        format lutf8lib.c as the project requires
#        just cov        rebuild with coverage, run tests, summarize lutf8lib.c
#        just uncovered  run cov, then list the lutf8lib.c lines it left uncovered
#        just sig3       list signatures in lutf8lib.c that span 2 / 3 lines

cc := env("CC", "cc")
lua := env("LUA", "lua")
lua_inc := env("LUA_INC", "/opt/homebrew/include/lua")
lua_lib := env("LUA_LIB", "/opt/homebrew/lib")
so := "lua-utf8.so"
cpath := 'package.cpath="./?.so;"..package.cpath'

default: test

build:
    {{ cc }} -O2 -shared -fPIC -I{{ lua_inc }} -L{{ lua_lib }} -llua -lm -o {{ so }} lutf8lib.c

test: build
    {{ lua }} -e '{{ cpath }}' test.lua
    {{ lua }} -e '{{ cpath }}' test_compat.lua
    {{ lua }} -e '{{ cpath }}' test_pm.lua

fmt:
    clang-format -i lutf8lib.c

# Coverage: same steps as the former cov.sh
cov:
    #!/usr/bin/env bash
    set -euo pipefail

    # Clean previous build/coverage artifacts so lcov only sees this run.
    rm -f lutf8lib.o lua-utf8.so lutf8lib.c.gcov \
          coverage.info lutf8lib.info
    find . -type f \( -name '*.gcda' -o -name '*.gcno' \) -delete

    # luarocks make accepts VAR=VALUE overrides on the command line.
    # We override CFLAGS to add --coverage (plus -fPIC because overriding
    # CFLAGS replaces the default that normally contains -fPIC), and LDFLAGS
    # to add --coverage at link time: the builtin backend links with
    # LD + LDFLAGS, so CFLAGS alone is not enough for the coverage runtime.
    luarocks make --no-install --deps-mode=none \
        rockspecs/luautf8-scm-1.rockspec \
        CFLAGS="-O1 -g --coverage -fPIC -DNDEBUG" \
        LDFLAGS="--coverage"

    # Run all requested tests.  LUA_CPATH is set so the freshly built
    # ./lua-utf8.so is found even on systems whose default cpath omits ".".
    LUA_CPATH="./?.so;;" lua test.lua
    LUA_CPATH="./?.so;;" lua test_compat.lua
    LUA_CPATH="./?.so;;" lua test_pm.lua

    # Capture coverage, keep only lutf8lib.c, and print its coverage summary.
    lcov --capture --directory . --output-file coverage.info --rc branch_coverage=1 --ignore-errors unsupported
    lcov --extract coverage.info '*/lutf8lib.c' --output-file lutf8lib.info --rc branch_coverage=1
    lcov --list lutf8lib.info --rc branch_coverage=1

# Uncovered lines: rebuild the coverage data first, so that the line numbers
# in lutf8lib.info match the current lutf8lib.c, then print every line lcov
# recorded with a zero hit count, with its source text.
uncovered: cov
    @awk '/^SF:/{z=($0 ~ /\/lutf8lib\.c$/)} z && /^DA:/ && /,0$/ {gsub(/DA:|,0/,""); print}' \
        lutf8lib.info 2>/dev/null | sort -n | while read -r ln; do \
        src=$(sed -n "${ln}p" lutf8lib.c 2>/dev/null); \
        echo "L$ln: $src"; \
    done

# Signature line check: same steps as the former .lutf8_sig3.py
check-sig:
    #!/usr/bin/env python3
    import re
    raw = open('lutf8lib.c').read().split('\n')
    two=[]; three=[]
    for i,l in enumerate(raw):
        if re.match(r'^(static |const |int |void |size_t |lua_)?[A-Za-z_].*\($', l.rstrip()):
            k=i
            while k < len(raw) and not raw[k].rstrip().endswith('{'):
                k+=1
                if k-i>6: break
            if k<len(raw) and raw[k].rstrip().endswith('{'):
                n=k-i+1
                nm=re.search(r'(\w+)\s*\(', l)
                if n==2: two.append(nm.group(1) if nm else '?')
                elif n>2: three.append(nm.group(1) if nm else '?')
    print('2-line signatures', len(two), two)
    print('3-line signatures', len(three), three)

# LuaLS check: it diagnoses a whole workspace and --check wants a directory,
# so the test files and the definition file go to a scratch one
luals:
    #!/usr/bin/env bash
    set -euo pipefail
    ws=$(mktemp -d)
    trap 'rm -rf "$ws"' EXIT
    cp test*.lua lua-utf8.d.lua "$ws"/
    lua-language-server --check="$ws" --checklevel=Warning
