-- KrakenD runs the core on gopher-lua (Lua 5.1 written in Go); these tests also run on LuaJIT, and must pass on both.
-- Each input broke the core on gopher-lua only:
-- - a long run of one kind of byte matched by a repeated pattern item overflowed the Go stack, which stops the whole
--   gateway (gopher-lua recurses once per byte; about six million bytes on a Mac, fewer with a smaller stack);
-- - joining more than about 5,000 pieces overflowed gopher-lua's Lua stack;
-- - tonumber read text without a '.' as a Go integer (nothing with an exponent, octal after a leading zero), and a
--   number past the largest double as nil.
local t = require('t')
local core = t.sources()
local json = core.json
local S = {}

local BIG = 8000000             -- bytes in a run: past what gopher-lua's recursion survives

local function decoded(text)
    local v, err = json.decode(text)
    if err then error('decode: ' .. tostring(err), 2) end
    return v
end

function S.json_reads_a_long_run_of_spaces()
    t.eq(decoded('[' .. string.rep(' ', BIG) .. '1]')[1], 1)
end

function S.json_reads_a_long_run_of_digits()
    t.eq(decoded('[1' .. string.rep('0', BIG) .. ']')[1], 1 / 0, 'past the largest double: Infinity, as in JavaScript')
end

function S.json_reads_a_long_run_of_zeros_in_a_fraction()
    t.eq(decoded('[0.' .. string.rep('0', BIG) .. '1]')[1], 0)
end

function S.json_reads_a_long_run_of_zeros_in_an_exponent()
    t.eq(decoded('[1e' .. string.rep('0', BIG) .. '5]')[1], 100000)
end

function S.json_reads_numbers_without_a_point()
    t.eq(decoded('[1e5,15e-1,1E+05,1e-08,1e+09,123456789012345678901234567890,12,-7,0]'),
         { 100000, 1.5, 100000, 1e-08, 1e+09, 1.2345678901234568e+29, 12, -7, 0 })
end

function S.json_numbers_past_the_largest_double_are_infinite()
    t.eq(decoded('[1e309,-1e309,1e-400,1e999999]'), { 1 / 0, -1 / 0, 0, 1 / 0 })
end

function S.json_exponents_past_six_digits_are_not_json()
    local v, err = json.decode('[1e1000000]')
    t.eq(v, nil)
    t.eq(err, 'not JSON')
    t.eq(select(2, json.decode('[1.5e-9999999]')), 'not JSON')
end

function S.json_writes_a_long_array()
    local a = {}
    for i = 1, 20000 do a[i] = i % 10 end
    local text = json.encode(json.array(a))
    t.eq(#text, 2 + 20000 + 19999)
    t.eq(decoded(text)[20000], 0)
end

function S.json_reads_a_long_string_with_escapes()
    local v = decoded('["' .. string.rep('a\\n', 20000) .. '"]')
    t.eq(#v[1], 40000)
end

function S.a_long_word_is_text()
    t.eq((core.bytes_rule(string.rep('a', BIG))), 'text')
end

function S.a_data_uri_with_a_long_media_type_is_text()
    local s = 'data:' .. string.rep('a', BIG) .. '/plain,hi'
    local kind, text = core.bytes_rule(s)
    t.eq(kind, 'text')
    t.ok(text == s, 'a head past 262 characters is not a data URI, so the text stays as it is')
end

function S.a_data_uri_with_a_long_parameter_is_text()
    local s = 'data:text/plain;' .. string.rep('a', BIG) .. '=b,hi'
    local kind, text = core.bytes_rule(s)
    t.eq(kind, 'text')
    t.ok(text == s)
end

function S.base64_with_a_long_run_of_padding()
    local kind, text = core.bytes_rule('data:application/octet-stream;base64,QUJD' .. string.rep('=', BIG))
    t.eq(kind, 'text')
    t.eq(text, 'data:application/octet-stream;base64,ABC')
end

function S.base64_with_spaces_and_padding_is_decoded()
    t.eq(select(2, core.bytes_rule('data:application/octet-stream;base64,QU JD\nRA =\r\n=')), 'data:application/octet-stream;base64,ABCD')
    t.eq(select(2, core.bytes_rule('data:application/octet-stream;base64,QU=JD')), 'data:application/octet-stream;base64,QU=JD',
         'padding inside is not base64, so the text stays as it is')
end

function S.percent_escapes_are_decoded()
    local _, text = core.bytes_rule('data:text/plain,%41%42' .. string.rep('%43', 3000) .. 'd')
    t.eq(text, 'data:text/plain,AB' .. string.rep('C', 3000) .. 'd')
    t.eq(select(2, core.bytes_rule('data:text/plain,%4')), 'data:text/plain,%4', 'a cut escape: the text stays as it is')
    t.eq(select(2, core.bytes_rule('data:text/plain,%zz')), 'data:text/plain,%zz')
end

-- A large image as base64 is decoded only as far as it takes to see it is not text. The whole payload is still checked
-- to be base64, so text after an image's first bytes is never left out of the scan. On gopher-lua, where os.clock is
-- wall time, checking 7 MB takes about 0.4 s and decoding all of it about 2.8 s (an Apple-silicon Mac): QUICK leaves
-- room for a busy machine and still catches a full decode. LuaJIT does both in about 0.15 s.
local PNG64 = 'iVBORw0KGgoAAAANSUhEUgAA'           -- a PNG's first 18 bytes, as base64
local QUICK = 1.5
function S.a_large_base64_image_is_read_quickly()
    local t0 = os.clock()
    local kind, text = core.bytes_rule('data:image/png;base64,' .. string.rep(PNG64, 300000))
    local dt = os.clock() - t0
    t.eq(kind, 'text')
    t.eq(text, 'data:image/png;base64,<binary, 7200000 characters>')
    t.ok(dt < QUICK, string.format('a 7 MB base64 image took %.2f s', dt))
end

function S.an_image_followed_by_what_is_not_base64_is_text()
    local s = 'data:image/png;base64,' .. PNG64 .. ' plain words, then a comma'
    t.ok(select(2, core.bytes_rule(s)) == s, 'not base64 throughout, so all of it is scanned as text')
    local s2 = 'data:image/png;base64,' .. PNG64 .. '==QUJD'
    t.ok(select(2, core.bytes_rule(s2)) == s2, 'base64 after the padding: text')
end

function S.long_base64_of_an_image_is_left_out_quickly()
    local t0 = os.clock()
    t.eq((core.bytes_rule(string.rep(PNG64, 300000))), 'skip')
    local dt = os.clock() - t0
    t.ok(dt < QUICK, string.format('7 MB of base64 took %.2f s', dt))
end

-- ---- what a body can cost: gopher-lua runs 4 to 30 times slower than LuaJIT, and its tables are about 5 times heavier --
local function cfg(extra)
    local x = { currentProfile = 'p' }
    for k, v in pairs(extra or {}) do x[k] = v end
    return core.settings(x)
end
local function no_headers() return '' end
local function timed(fn)
    local t0 = os.clock()
    local r = fn()
    return r, os.clock() - t0
end

-- The cap counts bytes (10 MiB): a body of 4-byte characters over it is refused before it is read, however few
-- characters it has.
function S.the_body_cap_counts_bytes()
    local body = '{"model":"m","messages":[{"role":"user","content":"' ..
                 string.rep('\240\144\128\128', math.floor(core.MAX_BODY / 4) + 1) .. '"}]}'
    local p, dt = timed(function() return core.read_request(body, no_headers, cfg()) end)
    t.eq(p.route, 'refuse')
    t.has(p.refuse.message, 'too large')
    t.ok(dt < 0.1 * t.SLOW, string.format('refused in %.2f s', dt))
end

-- More than MAX_VALUES JSON values is not read: every object or string costs at least one Lua table, so 3.5 million
-- empty objects in 10 MB took over 4 GB on gopher-lua.
function S.json_reads_at_most_max_values()
    local n = core.MAX_VALUES
    t.ok(json.decode('[' .. string.rep('1,', n - 2) .. '1]'), 'the array and n - 1 numbers: n values')
    local v, err = json.decode('[' .. string.rep('1,', n - 1) .. '1]')
    t.eq(v, nil)
    t.eq(err, 'too many values')
end

function S.a_body_of_many_small_values_is_refused_quickly()
    for _, unit in ipairs({ '{},', '"",', '1,', 'true,' }) do
        local body = '{"model":"m","messages":[{"role":"user","content":"hi"}],"x":[' ..
                     string.rep(unit, math.floor(9000000 / #unit)) .. '1]}'
        local p, dt = timed(function() return core.read_request(body, no_headers, cfg()) end)
        t.eq(p.route, 'refuse', unit)
        t.has(p.refuse.message, 'too many JSON values')
        t.ok(dt < 0.5 * t.SLOW, string.format('%s refused in %.2f s', unit, dt))
    end
    local body = '{"model":"m","messages":[{"role":"user","content":"hi"}],"x":[' .. string.rep('{},', 3000000) .. '{}]}'
    t.eq(core.read_request(body, no_headers, cfg({ onScanError = 'allow' })).route, 'pass',
         'onScanError allow passes it unscanned, as any body that cannot be read')
end

-- The costliest bodies under the cap are read within 15 s (the endpoint's timeout is 60 s). The bound is gopher-lua's;
-- LuaJIT is faster.
function S.the_costliest_bodies_under_the_cap_are_read_in_time()
    local room = core.MAX_BODY - 200
    local head = '{"model":"m","messages":[{"role":"user","content":'
    local bodies = {
        cjk = head .. '"' .. string.rep('\228\184\173', math.floor(room / 3)) .. '"}]}',
        astral = head .. '[{"type":"input_audio","input_audio":{"format":"wav","data":"' ..
                 string.rep('\240\144\128\128', math.floor(room / 4)) .. '"}}]}]}',
        upper = head .. '"' .. string.rep('A', room) .. '"}]}',
    }
    for _, name in ipairs({ 'cjk', 'astral', 'upper' }) do
        local _, dt = timed(function() return core.read_request(bodies[name], no_headers, cfg()) end)
        t.ok(dt < 15, string.format('%s: %.1f s', name, dt))
    end
end

-- KrakenD keeps nothing a source returns: the core leaves itself in a global. krakend-lua joins the files in sources
-- with '\n' and runs them as one chunk (binder.go: DoString(strings.Join(srcBlock, "\n"))): a file that ends in a
-- return breaks the chunk, and every call fails.
function S.the_sources_load_as_one_chunk_as_krakend_joins_them()
    local parts = {}
    for i, path in ipairs({ t.CORE, t.GLUE }) do
        local f = assert(io.open(path, 'rb'))
        parts[i] = f:read('*a')
        f:close()
    end
    local chunk, err = loadstring(table.concat(parts, '\n'), '=sources')
    t.ok(chunk, 'the joined sources compile: ' .. tostring(err))
    local was_core, was_glue = prisma_airs_core, prisma_airs
    prisma_airs_core, prisma_airs = nil, nil
    local ok, run_err = pcall(chunk)
    local core, glue = prisma_airs_core, prisma_airs
    prisma_airs_core, prisma_airs = was_core, was_glue
    t.ok(ok, 'the joined sources run: ' .. tostring(run_err))
    t.eq(core.VERSION, 'panw-airs-krakend1')
    t.eq(type(glue.pre), 'function')
    t.eq(type(glue.post), 'function')
end

function S.the_core_loaded_as_a_chunk_sets_its_global()
    local was = prisma_airs_core
    prisma_airs_core = nil
    local m = dofile(t.CORE)
    local core = prisma_airs_core
    prisma_airs_core = was                          -- the glue reads the global: other tests keep theirs
    t.ok(core ~= nil, 'prisma_airs_core is set')
    t.eq(m, nil, 'and it returns nothing (KrakenD joins the sources into one chunk)')
    t.eq(core.VERSION, 'panw-airs-krakend1')
    t.eq(core.APP_PREFIX, 'KrakenD-')
    t.eq(core.DEFAULT_USER, 'krakend')
end

return S
