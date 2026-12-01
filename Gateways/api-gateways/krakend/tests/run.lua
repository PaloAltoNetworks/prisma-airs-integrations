-- Test runner for the KrakenD guard: glua tests/run.lua [name-filter], or luajit tests/run.lua [name-filter]
-- Loads every tests/test_*.lua (each returns a table of name -> function), runs them in name order, and exits non-zero
-- on any failure. glua is gopher-lua's command (KrakenD's Lua engine); it leaves arg[0] unset, so the script's own path
-- comes from debug.getinfo there.
local function script_path()
    if arg and arg[0] then return arg[0] end
    local info = debug and debug.getinfo and debug.getinfo(1, 'S')
    return info and info.source and (info.source:gsub('^@', '')) or ''
end
local here = script_path():match('^(.*)/[^/]*$') or '.'
package.path = here .. '/?.lua;' .. here .. '/../prisma_airs/?.lua;' .. package.path

local T = {}
local function show(v, depth)
    depth = depth or 0
    if type(v) == 'string' then return string.format('%q', v) end
    if type(v) ~= 'table' or depth > 3 then return tostring(v) end
    local keys = {}
    for k in pairs(v) do keys[#keys + 1] = k end
    table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
    local parts = {}
    for _, k in ipairs(keys) do parts[#parts + 1] = tostring(k) .. '=' .. show(v[k], depth + 1) end
    return '{' .. table.concat(parts, ', ') .. '}'
end
T.show = show
local function same(a, b)
    if a == b then return true end
    if type(a) ~= 'table' or type(b) ~= 'table' then return false end
    for k, v in pairs(a) do if not same(v, b[k]) then return false end end
    for k in pairs(b) do if a[k] == nil then return false end end
    return true
end
function T.eq(a, b, msg)
    if not same(a, b) then error((msg and (msg .. ': ') or '') .. 'expected ' .. show(b) .. ', got ' .. show(a), 2) end
end
function T.ok(v, msg) if not v then error(msg or 'expected a true value', 2) end end
function T.raises(fn, pattern)
    local okk, err = pcall(fn)
    if okk then error('expected an error' .. (pattern and (' matching ' .. pattern) or ''), 2) end
    if pattern and not tostring(err):find(pattern) then error('error ' .. show(tostring(err)) .. ' does not match ' .. pattern, 2) end
    return err
end
function T.has(s, sub, msg)
    if type(s) ~= 'string' or not s:find(sub, 1, true) then error((msg and (msg .. ': ') or '') .. show(sub) .. ' not in ' .. show(s), 2) end
end
function T.hasnt(s, sub, msg)
    if type(s) == 'string' and s:find(sub, 1, true) then error((msg and (msg .. ': ') or '') .. show(sub) .. ' found in ' .. show(s), 2) end
end
-- The engine: LuaJIT defines the global jit; gopher-lua (KrakenD's) doesn't. gopher-lua runs the core 4 to 30 times
-- slower, and its os.clock is wall time, not CPU time (other load on the machine counts), so a test's time limit is
-- multiplied by T.SLOW there. Each limit still catches work that grows faster than the body (that costs 10 to 100 times
-- more).
T.ENGINE = jit and 'luajit' or 'gopher-lua'
T.CORE = here .. '/../prisma_airs/core.lua'          -- the core's file, for tests that load it as KrakenD does
T.GLUE = here .. '/../prisma_airs/krakend.lua'       -- the glue's file
T.SLOW = jit and 1 or 8
-- table.concat for long lists: gopher-lua pushes every piece onto a Lua stack of about 5,100 slots.
function T.join(list, sep)
    local parts = {}
    for i = 1, #list, 1000 do parts[#parts + 1] = table.concat(list, sep or '', i, math.min(i + 999, #list)) end
    return table.concat(parts, sep or '')
end
-- The sources as KrakenD loads them: krakend-lua joins the files in sources with '\n' and runs them as one chunk
-- (binder.go: DoString(strings.Join(srcBlock, "\n"))). Loaded once; returns the globals the chunk leaves.
function T.sources()
    if not T.loaded then
        local parts = {}
        for i, path in ipairs({ T.CORE, T.GLUE }) do
            local f = assert(io.open(path, 'rb'))
            parts[i] = f:read('*a')
            f:close()
        end
        assert(loadstring(table.concat(parts, '\n'), '=sources'))()
        T.loaded = { prisma_airs_core, prisma_airs }
    end
    return T.loaded[1], T.loaded[2]
end
package.loaded['t'] = T

local filter = arg and arg[1]
local files = {}
local p = io.popen('ls "' .. here .. '"')
for name in p:lines() do if name:match('^test_.*%.lua$') then files[#files + 1] = name end end
p:close()
table.sort(files)

local passed, failed = 0, 0
for _, f in ipairs(files) do
    local chunk, lerr = loadfile(here .. '/' .. f)
    if not chunk then
        failed = failed + 1
        print('FAIL ' .. f .. ' (load): ' .. tostring(lerr))
    else
        local okk, suite = pcall(chunk)
        if not okk or type(suite) ~= 'table' then
            failed = failed + 1
            print('FAIL ' .. f .. ' (setup): ' .. tostring(suite))
        else
            local names = {}
            for n in pairs(suite) do names[#names + 1] = n end
            table.sort(names)
            for _, n in ipairs(names) do
                local full = f:gsub('%.lua$', '') .. '.' .. n
                if not filter or full:find(filter, 1, true) then
                    local okt, err = pcall(suite[n])
                    if okt then passed = passed + 1 else failed = failed + 1; print('FAIL ' .. full .. ': ' .. tostring(err)) end
                end
            end
        end
    end
end
print(passed .. ' passed, ' .. failed .. ' failed')
os.exit(failed == 0 and 0 or 1)
