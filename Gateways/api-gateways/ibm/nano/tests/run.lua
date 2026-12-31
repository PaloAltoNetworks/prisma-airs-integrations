-- Test runner for the Nano steps: luajit tests/run.lua [name-filter], from this package's folder or any other.
-- Loads every tests/test_*.lua (each returns a table of name -> function), runs them in name order, and exits non-zero
-- on any failure.
local here = (arg and arg[0] or ''):match('^(.*)/[^/]*$') or '.'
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
