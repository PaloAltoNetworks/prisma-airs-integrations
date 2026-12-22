-- Prisma AIRS for KrakenD: the core, in Lua 5.1, made to run on gopher-lua, KrakenD's Lua (see "Two engines" below).
-- KrakenD loads it from an endpoint's modifier/lua-proxy `sources`, as a chunk: it sets one global, prisma_airs_core,
-- for krakend.lua, and needs no require, io or os.getenv. The tests run it on gopher-lua (glua) and on LuaJIT.
local M = {}
M.VERSION = 'panw-airs-krakend1'

local byte, char, sub, find, fmt, rep = string.byte, string.char, string.sub, string.find, string.format, string.rep
local floor, sort, tconcat = math.floor, table.sort, table.concat

-------------------------------------------------------------------------------------------------------------------
-- Two engines. KrakenD runs this file on gopher-lua (Lua 5.1 written in Go); the tests also run it on LuaJIT. Where
-- they differ, the core takes the way that works on both (tests/test_engine.lua):
-- - gopher-lua matches a repeated pattern item (*, + or -) by recursing once per byte it takes, so a long run (a body
--   of spaces, digits or base64) overflows the Go stack, which stops the whole gateway. A run's end is found with
--   run_end instead: a search for the first byte outside the set, which is a loop.
-- - gsub and gmatch collect every match before they return, so a pattern matching each byte of a large body takes
--   memory in proportion to the body: such work goes in slices, or in a loop.
-- - table.concat pushes every piece onto a Lua stack of about 5,100 slots: concat joins in steps.
-- - tonumber reads text without a '.' as a Go integer (octal after a leading zero, nothing with an exponent), and a
--   number past the largest double as nil: decimal() and the JSON reader give the text a '.' first.
-- - string.lower is Unicode-aware there (and rewrites bytes that are not UTF-8): lower() is ASCII only.
-- - math.huge is the largest double there, not infinity: INF is 1/0.
-- - gmatch panics there on some empty matches: split_commas splits on commas.
-- - x = f(x) and g(x) leaves x as it was there when f(x) is nil: such a line ends in "or nil".
-------------------------------------------------------------------------------------------------------------------
local CONCAT_STEP = 1000
local function concat(t, sep, i, j)
    sep, i, j = sep or '', i or 1, j or #t
    if j - i < CONCAT_STEP then return tconcat(t, sep, i, j) end
    local parts = {}
    for k = i, j, CONCAT_STEP do parts[#parts + 1] = tconcat(t, sep, k, k + CONCAT_STEP - 1 < j and k + CONCAT_STEP - 1 or j) end
    return concat(parts, sep)
end

M.concat = concat

-- The last byte of the run that starts at pos, given the bytes that end it as one pattern item ('[^ \t\r\n]' ends a run
-- of JSON spaces): pos - 1 when the byte at pos already ends it. find(s, '^[set]*', pos) without the recursion.
local function run_end(s, pos, ender)
    local k = find(s, ender, pos)
    return (k or #s + 1) - 1
end

-- A decimal integer's text ('+08', '-5', '308') as a number.
local function decimal(s) return tonumber(s .. '.0') end

-- Infinity: gopher-lua's math.huge is the largest double, not infinity.
local INF = 1 / 0

-- The parts of s between commas ('a,,b' gives 'a', '', 'b'), without gmatch, which panics on some empty matches on
-- gopher-lua.
local function split_commas(s)
    local out, i = {}, 1
    while true do
        local k = find(s, ',', i, true)
        if not k then out[#out + 1] = sub(s, i); return out end
        out[#out + 1] = sub(s, i, k - 1)
        i = k + 1
    end
end

local LOWER = {}
for c = 65, 90 do LOWER[char(c)] = char(c + 32) end
local SLICE = 4096
-- A gsub that replaces rebuilds its whole text once per match on gopher-lua, so those run on short slices; a gsub given
-- NO_CHANGE (a table with no entries) only counts its matches, and copies nothing.
local REPLACE_SLICE = 256
local NO_CHANGE = {}
-- ASCII lowercase; every other byte stays as it is.
local function lower(s)
    if not find(s, '%u') then return s end
    if #s <= REPLACE_SLICE then return (string.gsub(s, '%u', LOWER)) end
    local out = {}
    for i = 1, #s, REPLACE_SLICE do out[#out + 1] = (string.gsub(sub(s, i, i + REPLACE_SLICE - 1), '%u', LOWER)) end
    return concat(out)
end
M.lower = lower

-------------------------------------------------------------------------------------------------------------------
-- UTF-8: every length, offset and limit counts characters (code points), never bytes.
-------------------------------------------------------------------------------------------------------------------
-- The code point at byte k of s and its length in bytes, or nil when the bytes there are not well-formed UTF-8.
local function utf8_at(s, k)
    local c = byte(s, k)
    if not c then return nil end
    if c < 0x80 then return c, 1 end
    if c >= 0xC2 and c <= 0xDF then
        local c2 = byte(s, k + 1)
        if c2 and c2 >= 0x80 and c2 <= 0xBF then return (c - 0xC0) * 64 + (c2 - 0x80), 2 end
        return nil
    end
    if c >= 0xE0 and c <= 0xEF then
        local c2, c3 = byte(s, k + 1, k + 2)
        if not c3 then return nil end
        local lo, hi = 0x80, 0xBF
        if c == 0xE0 then lo = 0xA0 elseif c == 0xED then hi = 0x9F end
        if c2 < lo or c2 > hi or c3 < 0x80 or c3 > 0xBF then return nil end
        return (c - 0xE0) * 4096 + (c2 - 0x80) * 64 + (c3 - 0x80), 3
    end
    if c >= 0xF0 and c <= 0xF4 then
        local c2, c3, c4 = byte(s, k + 1, k + 3)
        if not c4 then return nil end
        local lo, hi = 0x80, 0xBF
        if c == 0xF0 then lo = 0x90 elseif c == 0xF4 then hi = 0x8F end
        if c2 < lo or c2 > hi or c3 < 0x80 or c3 > 0xBF or c4 < 0x80 or c4 > 0xBF then return nil end
        return (c - 0xF0) * 262144 + (c2 - 0x80) * 4096 + (c3 - 0x80) * 64 + (c4 - 0x80), 4
    end
    return nil
end

-- Whether bytes i..j of s are well-formed UTF-8. The search stays inside i..j: searching s from i would run to the end
-- of the whole body for every string chunk, which is quadratic on ASCII text with escapes.
local function utf8_ok(s, i, j)
    if j < i then return true end
    local t = (i == 1 and j == #s) and s or sub(s, i, j)
    local k = find(t, '[\128-\255]')
    while k do
        local cp, len = utf8_at(t, k)
        if not cp then return false end                 -- a sequence cut at j has no bytes past it in t, so it fails here
        k = find(t, '[\128-\255]', k + len)
    end
    return true
end
M.utf8_ok = function(s) return utf8_ok(s, 1, #s) end

local function utf8_char(cp)
    if cp < 0x80 then return char(cp) end
    if cp < 0x800 then return char(0xC0 + floor(cp / 64), 0x80 + cp % 64) end
    if cp < 0x10000 then return char(0xE0 + floor(cp / 4096), 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64) end
    return char(0xF0 + floor(cp / 262144), 0x80 + floor(cp / 4096) % 64, 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64)
end

-- The number of characters in s (s is well-formed UTF-8): its bytes less its continuation bytes, counted a slice at a
-- time (a gsub over the whole of s collects a match per byte on gopher-lua). A long text is counted several times on its
-- way through (read, joined, cut, scanned), so the counts of the last 8 long texts are kept.
local KEPT, KEPT_KEYS, KEPT_NEXT = {}, {}, 1
function M.chars(s)
    local n = #s
    local long = n >= 65536
    if long and KEPT[s] then return KEPT[s] end
    if find(s, '[\128-\191]') then
        for i = 1, #s, SLICE do
            local _, c = string.gsub(sub(s, i, i + SLICE - 1), '[\128-\191]', NO_CHANGE)
            n = n - c
        end
    end
    if long then
        local old = KEPT_KEYS[KEPT_NEXT]
        if old then KEPT[old] = nil end
        KEPT_KEYS[KEPT_NEXT], KEPT[s] = s, n
        KEPT_NEXT = KEPT_NEXT % 8 + 1
    end
    return n
end

-- The number of characters in any bytes, each byte that is not part of well-formed UTF-8 counting as one (as a reader
-- that replaces such bytes with U+FFFD counts them, or more), counted until there are more than max. A run of stray
-- continuation bytes is skipped in one step.
local function chars_any(s, max)
    local count, pos, n = 0, 1, #s
    while pos <= n and count <= max do
        local k = find(s, '[\128-\255]', pos)
        if not k then return count + n - pos + 1 end
        count = count + (k - pos)                                   -- the ASCII before it
        local cp, len = utf8_at(s, k)
        if cp then
            count, pos = count + 1, k + len
        else
            local e = run_end(s, k + 1, '[^\128-\191]')
            count, pos = count + 1 + (e - k), e + 1
        end
    end
    return count
end

-- Characters i..j of s, as string.sub counts bytes (negative positions count from the end).
function M.sub(s, i, j)
    local n = M.chars(s)
    j = j or n
    if i < 0 then i = n + i + 1 end
    if j < 0 then j = n + j + 1 end
    if i < 1 then i = 1 end
    if j > n then j = n end
    if i > j then return '' end
    if n == #s then return sub(s, i, j) end
    local count, bi, bj = 0, nil, nil
    for k = 1, #s do
        local c = byte(s, k)
        if c < 0x80 or c >= 0xC0 then
            count = count + 1
            if count == i then bi = k end
            if count == j + 1 then bj = k - 1; break end
        end
    end
    return sub(s, bi, bj or #s)
end
-- At most n characters of s, whole, reading only its first 4n bytes: s is valid UTF-8 (the decoder refuses any other), so
-- its first n characters lie inside them. A client's model name can be megabytes long.
function M.first_chars(s, n) return M.sub(sub(s, 1, 4 * n), 1, n) end

-------------------------------------------------------------------------------------------------------------------
-- JSON: the core's own reader and writer, so it depends on no JSON library. Arrays and objects stay apart,
-- null is a value (json.null), duplicate keys and text that is not UTF-8 are refused, and the reader keeps each string
-- value's byte range in the raw text, so a mask rewrites only those bytes.
-------------------------------------------------------------------------------------------------------------------
local json = {}
M.json = json

local NULL = setmetatable({}, { __tostring = function() return 'null' end })
json.null = NULL
local ARRAY_MT = { __jsontype = 'array' }
local MAX_DEPTH = 64
-- LuaJIT's tonumber, which reads each number, takes about a microsecond up to 1e+-30 but 30 to 50 microseconds past
-- 1e+-300, and up to 200 with 800 digits: a body may hold at most this many numbers past 1e+-30 ('too complex').
local MAX_FAR = 1000
-- JSON values a body may hold: every object or string costs one Lua table or more, and gopher-lua's tables are about five
-- times LuaJIT's, so 3.5 million empty objects (10 MB) took over 4 GB there. Past it the body can't be read.
M.MAX_VALUES = 100000

local function jtype(v)
    if type(v) ~= 'table' then return nil end
    local mt = getmetatable(v)
    return mt and mt.__jsontype or nil
end
-- An empty table in a body passed as a table (from_table) is 'empty': Lua has no [] or {} of its own, and a table with
-- nothing in it hides nothing either way, so it reads as an empty list and as an empty object, whichever a reader expects.
local EMPTY_MT = { __jsontype = 'empty', order = {} }
function json.is_array(v) local j = jtype(v); return j == 'array' or j == 'empty' end
function json.is_object(v) local j = jtype(v); return j == 'object' or j == 'empty' end
function json.array(t) return setmetatable(t or {}, ARRAY_MT) end
function json.ordered(order, t) return setmetatable(t or {}, { __jsontype = 'object', order = order }) end
function json.object(t) return setmetatable(t or {}, { __jsontype = 'object', order = {} }) end
-- The name of o's member that folds to k (k is lowercase ASCII, its own fold) when that member's name is not k itself,
-- else nil: kept by the decoder for every object, in one table lookup.
function json.variant(o, k)
    local mt = getmetatable(o)
    local v = mt and mt.variants
    return v and v[k] or nil
end

-- Spans are kept by the object or array that holds the string, then by its key or index, so they take memory in
-- proportion to the body (a full path per string grew with the square of it). A string at the top level sits under
-- json.ROOT at index 1. An array holds only indexes and an object only names, so an index and a name never collide.
local ROOT = setmetatable({}, { __tostring = function() return 'json.ROOT' end })
json.ROOT = ROOT
function json.span(spans, holder, key)
    local t = spans and holder ~= nil and spans[holder]
    return t and t[key] or nil
end

local SIMPLE_ESC = { [34] = '"', [92] = '\\', [47] = '/', [98] = '\b', [102] = '\f', [110] = '\n', [114] = '\r', [116] = '\t' }
local JSON_ERR = {}   -- the marker on errors the reader raises itself

-- A member name as a backend that ignores case reads it: Go's encoding/json and ASP.NET match names without case, and
-- the later member wins. ASCII lowercase, plus the four letters those fold into ASCII: U+017F (long s) to s, U+212A
-- (Kelvin sign) to k, U+0131 (dotless i) and U+0130 (dotted capital I) to i. Two names that fold the same are duplicates.
local function fold4(x) return (string.gsub(x, '\197\191', 's'):gsub('\226\132\170', 'k'):gsub('\196[\176\177]', 'i')) end
local function fold(k)
    local f = lower(k)
    if not find(f, '[\196\197\226]') then return f end
    if #f <= REPLACE_SLICE then return fold4(f) end
    -- A slice at a time, each ending where a character ends (a name is well-formed UTF-8), so no letter is cut in two.
    local out, i, n = {}, 1, #f
    while i <= n do
        local j = i + REPLACE_SLICE - 1
        while j < n do
            local c = byte(f, j + 1)
            if c < 128 or c > 191 then break end
            j = j + 1
        end
        out[#out + 1] = fold4(sub(f, i, j))
        i = j + 1
    end
    return concat(out)
end

-- decode(text) -> value, nil, spans | nil, err [, tree]. err: 'not JSON', 'duplicate keys', 'invalid UTF-8', 'nested too
-- deeply', 'too complex' (more than MAX_FAR numbers past 1e+-30), 'too many values' (more than MAX_VALUES); with
-- 'duplicate keys' the tree comes too (the later of two members wins, as JavaScript's JSON.parse keeps it), for what a
-- refusal needs to know (the stream kind, the model), never for scanning.
-- json.span(spans, holder, key) = { first, last }: the byte range of each string value's token (its quotes included).
-- An object whose member names are not all their own fold keeps them by fold (its metatable's variants: fold -> name), so
-- a reader looking for a name can tell in one step that the member is there in another letter case (json.variant).
function json.decode(s)
    if type(s) ~= 'string' then return nil, 'not JSON' end
    local pos, n = 1, #s
    local spans, dup, values, budget = {}, false, 0, M.MAX_VALUES
    local function throw(e) error({ [JSON_ERR] = e }, 0) end
    local function ws()
        pos = run_end(s, pos, '[^ \t\r\n]') + 1
    end
    local function str()
        local first = pos
        pos = pos + 1
        local buf = {}
        while true do
            local a = find(s, '[%z\1-\31"\\]', pos)
            if not a then throw('not JSON') end
            if a > pos then
                if not utf8_ok(s, pos, a - 1) then throw('invalid UTF-8') end
                buf[#buf + 1] = sub(s, pos, a - 1)
            end
            local c = byte(s, a)
            if c == 34 then
                pos = a + 1
                return concat(buf), first, a
            elseif c == 92 then
                local e = byte(s, a + 1)
                if e == 117 then
                    local hex = sub(s, a + 2, a + 5)
                    if not find(hex, '^%x%x%x%x$') then throw('not JSON') end
                    local cp, nxt = tonumber(hex, 16), a + 6
                    if cp >= 0xD800 and cp <= 0xDBFF then
                        local lo = sub(s, nxt, nxt + 1) == '\\u' and sub(s, nxt + 2, nxt + 5) or ''
                        lo = find(lo, '^%x%x%x%x$') and tonumber(lo, 16) or nil
                        if lo and lo >= 0xDC00 and lo <= 0xDFFF then
                            cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
                            nxt = nxt + 6
                        else
                            cp = 0xFFFD                     -- a lone high surrogate
                        end
                    elseif cp >= 0xDC00 and cp <= 0xDFFF then
                        cp = 0xFFFD                         -- a lone low surrogate
                    end
                    buf[#buf + 1] = utf8_char(cp)
                    pos = nxt
                else
                    local r = e and SIMPLE_ESC[e]
                    if not r then throw('not JSON') end
                    buf[#buf + 1] = r
                    pos = a + 2
                end
            else
                throw('not JSON')                           -- a raw control character
            end
        end
    end
    local far = 0
    local function num()
        local start, p = pos, pos
        if byte(s, p) == 45 then p = p + 1 end
        local lead = p                                      -- the integer part's first digit
        local c = byte(s, p)
        if c == 48 then
            p = p + 1
        elseif c and c >= 49 and c <= 57 then
            p = run_end(s, p + 1, '%D') + 1
        else
            throw('not JSON')
        end
        local int_digits, frac, frac_end = p - lead, nil, nil
        if byte(s, p) == 46 then
            local e = run_end(s, p + 1, '%D')
            if e < p + 1 then throw('not JSON') end
            frac, frac_end = p + 1, e
            p = e + 1
        end
        local e10, has_e = 0, false
        c = byte(s, p)
        if c == 101 or c == 69 then
            has_e = true
            p = p + 1
            c = byte(s, p)
            local neg = c == 45
            if c == 43 or c == 45 then p = p + 1 end
            local e = run_end(s, p, '%D')
            if e < p then throw('not JSON') end
            local d = e - p + 1
            if d == 1 then e10 = byte(s, p) - 48
            elseif d == 2 then local a, b = byte(s, p, e); e10 = a * 10 + b - 528
            elseif d == 3 then local a, b, x = byte(s, p, e); e10 = a * 100 + b * 10 + x - 5328
            else
                local z = run_end(s, p, '[^0]')             -- leading zeros
                if e - z > 9 then e10 = 1e9 elseif e > z then e10 = decimal(sub(s, z + 1, e)) end
            end
            if neg then e10 = -e10 end
            p = e + 1
        end
        pos = p
        -- How far the number is from 1, in powers of ten (the exponent of its first significant digit; none for zero).
        local m
        if byte(s, lead) ~= 48 then
            m = e10 + int_digits - 1
        elseif frac then
            local z = frac - 1                              -- the fraction's leading zeros end at z
            if byte(s, frac) == 48 then z = run_end(s, frac, '[^0]') end
            if z < frac_end then m = e10 - (z - frac + 2) end
        end
        if m and (m > 30 or m < -30) then
            far = far + 1
            if far > MAX_FAR then throw('too complex') end
        end
        -- Past a six-digit exponent the body is not JSON: LuaJIT reads such a number as nil, which would drop the member or
        -- end the array early, hiding what follows from the scan. The rule is the core's own, so both engines keep it.
        if e10 > 999999 or e10 < -999999 then throw('not JSON') end
        -- The text gets a '.' and its exponent as a plain number ('1e05' reads as '1.0e5'): gopher-lua reads text without
        -- a '.' as a Go integer. A number too large for a double reads as nil there (Infinity in LuaJIT), and one with very
        -- many digits as nil in LuaJIT: both are Infinity or 0 by m, as in JavaScript.
        local t = sub(s, start, lead + int_digits - 1) .. '.' .. (frac and sub(s, frac, frac_end) or '0') ..
                  (has_e and ('e' .. fmt('%d', e10)) or '')
        local x = tonumber(t)
        if x == nil then
            x = (m and m > 0) and INF or 0
            if byte(s, start) == 45 then x = -x end
        end
        return x
    end
    local value
    value = function(depth, holder, key)
        values = values + 1
        if values > budget then throw('too many values') end
        ws()
        local c = byte(s, pos)
        if c == 34 then
            local v, first, last = str()
            local t = spans[holder]
            if not t then t = {}; spans[holder] = t end
            t[key] = { first, last }
            return v
        elseif c == 123 then
            if depth >= MAX_DEPTH then throw('nested too deeply') end
            pos = pos + 1
            local order, folded = {}, nil       -- folded only once a member arrives: empty objects cost a table less
            local mt = { __jsontype = 'object', order = order }
            local obj = setmetatable({}, mt)
            ws()
            if byte(s, pos) == 125 then pos = pos + 1; return obj end
            while true do
                ws()
                if byte(s, pos) ~= 34 then throw('not JSON') end
                local k = str()
                ws()
                if byte(s, pos) ~= 58 then throw('not JSON') end
                pos = pos + 1
                local v = value(depth + 1, obj, k)
                local f = fold(k)
                folded = folded or {}
                if folded[f] then dup = true end
                folded[f] = true
                if f ~= k then
                    if not mt.variants then mt.variants = {} end
                    mt.variants[f] = k
                end
                if rawget(obj, k) ~= nil then dup = true else order[#order + 1] = k end
                rawset(obj, k, v)
                ws()
                local d = byte(s, pos)
                if d == 44 then pos = pos + 1
                elseif d == 125 then pos = pos + 1; return obj
                else throw('not JSON') end
            end
        elseif c == 91 then
            if depth >= MAX_DEPTH then throw('nested too deeply') end
            pos = pos + 1
            local arr = setmetatable({}, ARRAY_MT)
            ws()
            if byte(s, pos) == 93 then pos = pos + 1; return arr end
            local i = 0
            while true do
                i = i + 1
                arr[i] = value(depth + 1, arr, i)
                ws()
                local d = byte(s, pos)
                if d == 44 then pos = pos + 1
                elseif d == 93 then pos = pos + 1; return arr
                else throw('not JSON') end
            end
        elseif c == 116 then
            if sub(s, pos, pos + 3) ~= 'true' then throw('not JSON') end
            pos = pos + 4; return true
        elseif c == 102 then
            if sub(s, pos, pos + 4) ~= 'false' then throw('not JSON') end
            pos = pos + 5; return false
        elseif c == 110 then
            if sub(s, pos, pos + 3) ~= 'null' then throw('not JSON') end
            pos = pos + 4; return NULL
        elseif c == 45 or (c and c >= 48 and c <= 57) then
            return num()
        end
        throw('not JSON')
    end
    if sub(s, 1, 3) == '\239\187\191' then pos = 4 end       -- a byte order mark
    local ok, result = pcall(function()
        local v = value(0, ROOT, 1)
        ws()
        if pos <= n then throw('not JSON') end
        return v
    end)
    if not ok then
        if type(result) == 'table' and result[JSON_ERR] then return nil, result[JSON_ERR] end
        error(result, 0)
    end
    if dup then return nil, 'duplicate keys', nil, result end
    return result, nil, spans
end

local ESC = { [34] = '\\"', [92] = '\\\\', [8] = '\\b', [12] = '\\f', [10] = '\\n', [13] = '\\r', [9] = '\\t' }

-- A JSON string. ascii: everything past ASCII as \u escapes (the wire form). Otherwise UTF-8 stays as it is (the form
-- JavaScript's JSON.stringify writes, for text that gets scanned). Either way bytes that are not UTF-8 become U+FFFD.
local function encode_string(v, ascii)
    local out, i, n = {}, 1, #v
    while i <= n do
        local a = find(v, '[%z\1-\31"\\\128-\255]', i)
        if not a then out[#out + 1] = sub(v, i); break end
        if a > i then out[#out + 1] = sub(v, i, a - 1) end
        local c = byte(v, a)
        if c < 0x80 then
            out[#out + 1] = ESC[c] or fmt('\\u%04x', c)
            i = a + 1
        else
            local cp, len = utf8_at(v, a)
            if not cp then
                out[#out + 1] = ascii and '\\ufffd' or '\239\191\189'
                i = a + 1
            elseif not ascii then
                out[#out + 1] = sub(v, a, a + len - 1)
                i = a + len
            elseif cp >= 0x10000 then
                local w = cp - 0x10000
                out[#out + 1] = fmt('\\u%04x\\u%04x', 0xD800 + floor(w / 0x400), 0xDC00 + w % 0x400)
                i = a + len
            else
                out[#out + 1] = fmt('\\u%04x', cp)
                i = a + len
            end
        end
    end
    return '"' .. concat(out) .. '"'
end
json.encode_string = encode_string

-- The fewest significant digits that read back as x (x > 0, finite), and n, so that x = 0.<digits> * 10^n: what
-- JavaScript's Number::toString picks (of those, the nearest to x; the even one on a tie). It works from x's own digits
-- (string.format writes them exactly) and the half gaps to x's neighbours, instead of reading each candidate back:
-- LuaJIT reads a number with a large exponent slowly (about 35 microseconds near 1e-300), and trying every length that way
-- made one subnormal cost 1.5 ms. At each length k the candidates are x cut to k digits and the next k-digit number up;
-- one reads back as x when its distance to x is inside the half gap on its side (below a power of two the doubles are
-- twice as close). A candidate too close to a half gap to tell is read back when x is within 1e+-40, where that is
-- cheap; further out it counts as outside and a longer one is written (it still reads back as x). 17 digits always do.
local NINES = { ['0'] = '9', ['1'] = '8', ['2'] = '7', ['3'] = '6', ['4'] = '5', ['5'] = '4', ['6'] = '3', ['7'] = '2', ['8'] = '1', ['9'] = '0' }
local POW10, ZEROS, ALL9, HALF = {}, {}, {}, {}
for i = 0, 22 do POW10[i] = 10 ^ i end                  -- exact
for i = 1, 40 do ZEROS[i], ALL9[i], HALF[i] = rep('0', i), rep('9', i), '5' .. rep('0', i - 1) end
local SMALLEST_NORMAL = 2.2250738585072014e-308
local function strip(d) return (string.gsub(d, '0+$', '')) end
-- The k-digit number above x: X's first k digits plus one in the last place ('129' -> '130', '99' -> '100'), and its n.
local function up_of(X, k, n)
    local i = k
    while i > 0 and byte(X, i) == 57 do i = i - 1 end
    if i == 0 then return '1' .. ZEROS[k], n + 1 end
    return sub(X, 1, i - 1) .. char(byte(X, i) + 1) .. rep('0', k - i), n
end
-- Whether a distance f * 10^(n-k) is inside a half gap H * 10^eu, where P = 10^(n-k-eu): true, false, or nil when the two
-- are too close to tell (f is read from 24 digits: off by at most 1e-24, and by rounding).
local function inside(f, P, H)
    local v = f * P
    local err = 1e-15 * v + 1e-23 * P
    if v + err < H * (1 - 1e-15) then return true end
    if v - err > H * (1 + 1e-15) then return false end
    return nil
end
-- Whether 0.<d> * 10^ex reads back as x, read once per candidate; only where that is cheap (x within 1e+-40).
local function reads_back(x, known, d, ex)
    local key = strip(d) .. 'e' .. ex
    if known[key] == nil then known[key] = tonumber('0.' .. d .. 'e' .. ex) == x end
    return known[key]
end
local function down_in(x, s, k, tail, P, lo)
    local r = inside(tonumber('0.' .. tail), P, lo)
    if r == nil and s.cheap then r = reads_back(x, s.known, sub(s.X, 1, k), s.n) end
    return r
end
local function up_in(x, s, k, tail, P, hi)
    local r = inside(tonumber('0.' .. string.gsub(tail, '%d', NINES)) + 1e-24, P, hi)  -- 1 - f, from its digits
    if r == nil and s.cheap then r = reads_back(x, s.known, up_of(s.X, k, s.n)) end
    return r
end
local function shortest(x)
    local f40 = fmt('%.40e', x)                                     -- 41 significant digits, correctly rounded
    local X, n = sub(f40, 1, 1) .. sub(f40, 3, 42), decimal(sub(f40, 44)) + 1
    local m, e2 = math.frexp(x)
    local u = fmt('%.17e', x < SMALLEST_NORMAL and 2 ^ -1074 or 2 ^ (e2 - 53))   -- the gap to the next double up
    local U, eu = tonumber(sub(u, 1, 19)), decimal(sub(u, 21))
    local hi = U / 2
    local lo = (m == 0.5 and x > SMALLEST_NORMAL) and U / 4 or hi
    local s = { X = X, n = n, cheap = n >= -40 and n <= 40, known = {} }
    for k = 1, 16 do
        local c = n - k - eu
        -- Where k-digit numbers are 100 half gaps apart or more (c >= 2), one is inside only when the next c - 1 digits
        -- are all 0 or all 9.
        local near = c < 2
        if not near then
            local run = sub(X, k + 1, k + c - 1)
            near = run == ZEROS[c - 1] or run == ALL9[c - 1]
        end
        if near then
            local tail, rest, half = sub(X, k + 1, k + 24), sub(X, k + 1), HALF[41 - k]
            local P = c >= 0 and (POW10[c] or 10 ^ c) or 1 / (POW10[-c] or 10 ^ -c)
            if rest < half then
                -- The one below is nearer. Its half gap is no wider, so only below a power of two can the one above be
                -- inside when it is not.
                if down_in(x, s, k, tail, P, lo) then return strip(sub(X, 1, k)), n end
                if lo < hi and up_in(x, s, k, tail, P, hi) then local d, e = up_of(X, k, n); return strip(d), e end
            elseif rest > half then
                if up_in(x, s, k, tail, P, hi) then local d, e = up_of(X, k, n); return strip(d), e end
            else                                                    -- halfway: both, the even one
                local dn, upn = down_in(x, s, k, tail, P, lo), up_in(x, s, k, tail, P, hi)
                if dn and (not upn or byte(X, k) % 2 == 0) then return strip(sub(X, 1, k)), n end
                if upn then local d, e = up_of(X, k, n); return strip(d), e end
            end
        end
    end
    local t = fmt('%.16e', x)                                       -- the nearest 17-digit number
    return strip(sub(t, 1, 1) .. sub(t, 3, 18)), decimal(sub(t, 20)) + 1
end

-- A number as JavaScript writes it (String(), and JSON.stringify for a finite one): the fewest digits that read back as
-- the same double, plain from 1e-7 up to 1e21, exponent notation outside it.
local function js_number(x)
    if x ~= x then return 'NaN' end
    if x == INF then return 'Infinity' end
    if x == -INF then return '-Infinity' end
    if x == floor(x) and x >= -9007199254740992 and x <= 9007199254740992 then return fmt('%d', x) end
    if x < 0 then return '-' .. js_number(-x) end
    -- From 1e-4 up to 1e15 (most numbers) %.<k>g writes JavaScript's text once its k digits read back: k = 15 also covers
    -- every shorter number (see shortest), then 16, then 17 (unless x is a power of two, which shortest handles).
    if x >= 1e-4 and x < 1e15 then
        local g = fmt('%.15g', x)
        if tonumber(g) == x then return g end
        g = fmt('%.16g', x)
        if tonumber(g) == x then return g end
        if math.frexp(x) ~= 0.5 then return fmt('%.17g', x) end
    end
    local digits, n = shortest(x)
    local k = #digits
    if k <= n and n <= 21 then return digits .. rep('0', n - k) end
    if n > 0 and n <= 21 then return sub(digits, 1, n) .. '.' .. sub(digits, n + 1) end
    if n > -6 and n <= 0 then return '0.' .. rep('0', -n) .. digits end
    local e = n - 1
    return sub(digits, 1, 1) .. (k > 1 and ('.' .. sub(digits, 2)) or '') .. 'e' .. (e < 0 and '-' or '+') .. fmt('%d', e < 0 and -e or e)
end
json.js_number = js_number

local function encode_number(x)
    if x ~= x or x == INF or x == -INF then return 'null' end
    return js_number(x)
end

-- A member name JavaScript reads as an array index (0 to 4294967294, written without a leading zero): its number.
local function index_name(k)
    if type(k) ~= 'string' or #k > 10 or not find(k, '^%d+$') or (#k > 1 and byte(k, 1) == 48) then return nil end
    local n = tonumber(k)
    return n <= 4294967294 and n or nil
end

-- An object's keys in JavaScript's order: names that are array indexes first, in numeric order, then the others as read
-- or as declared (json.ordered), then any others in sorted order.
local function object_keys(v)
    local keys, seen, listed = {}, {}, {}
    local mt = getmetatable(v)
    if mt and mt.order then
        for _, k in ipairs(mt.order) do
            if rawget(v, k) ~= nil and not seen[k] then listed[#listed + 1] = k; seen[k] = true end
        end
    end
    local rest = {}
    for k in pairs(v) do if not seen[k] then rest[#rest + 1] = k end end
    sort(rest, function(a, b) return tostring(a) < tostring(b) end)
    for _, k in ipairs(rest) do listed[#listed + 1] = k end
    local idx = {}
    for _, k in ipairs(listed) do if index_name(k) then idx[#idx + 1] = k end end
    if #idx == 0 then return listed end
    sort(idx, function(a, b) return index_name(a) < index_name(b) end)
    for _, k in ipairs(idx) do keys[#keys + 1] = k end
    for _, k in ipairs(listed) do if not index_name(k) then keys[#keys + 1] = k end end
    return keys
end
json.keys = object_keys

local function encode(v, depth, ascii)
    if v == nil or v == NULL then return 'null' end
    local tv = type(v)
    if tv == 'boolean' then return v and 'true' or 'false' end
    if tv == 'number' then return encode_number(v) end
    if tv == 'string' then return encode_string(v, ascii) end
    if tv ~= 'table' then error('cannot write a ' .. tv .. ' as JSON', 0) end
    if depth > MAX_DEPTH * 2 then error('nested too deeply to write as JSON', 0) end
    local jt, is_array = jtype(v), false
    if jt == 'array' then
        is_array = true
    elseif jt == nil then
        local count = 0
        for _ in pairs(v) do count = count + 1 end
        is_array = count > 0 and count == #v
    end
    local parts = {}
    if is_array then
        for i = 1, #v do parts[i] = encode(v[i], depth + 1, ascii) end
        return '[' .. concat(parts, ',') .. ']'
    end
    for _, k in ipairs(object_keys(v)) do
        parts[#parts + 1] = encode_string(tostring(k), ascii) .. ':' .. encode(rawget(v, k), depth + 1, ascii)
    end
    return '{' .. concat(parts, ',') .. '}'
end
-- The wire form: ASCII only.
function json.encode(v) return encode(v, 0, true) end
-- The text form: UTF-8 kept, as JSON.stringify writes it.
function json.encode_text(v) return encode(v, 0, false) end

-------------------------------------------------------------------------------------------------------------------
-- Settings: every value read strictly. Unset or blank takes the default; a value that can't be read refuses every call
-- ('config'), with a message that names the setting and never its value.
-------------------------------------------------------------------------------------------------------------------
M.DEFAULT_ENDPOINT = 'service.api.aisecurity.paloaltonetworks.com'
M.SCAN_PATH = '/v1/scan/sync/request'
local SETTING_NAMES = { 'currentProfile', 'enforcementMode', 'failOpen', 'onScanError', 'scanMessageRoles', 'maxScanChars',
                        'truncationFailClosed', 'applyDlpMasking', 'allowDocumentReferences', 'blockStatus', 'appName', 'agentId',
                        'agentVersion', 'prismaAirsEndpoint' }
local KNOWN = {}
for _, k in ipairs(SETTING_NAMES) do KNOWN[k] = true end

function M.config_message(name)
    return 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: ' .. name .. '.'
end

-- s without ASCII whitespace at either end, in linear time: gsub('%s+$') backtracks across every long run of inner
-- whitespace, so a header with 32,768 inner spaces took seconds.
local function trim(s)
    local a = find(s, '%S')
    if not a then return '' end
    local b = #s
    local c = byte(s, b)
    while c == 32 or (c >= 9 and c <= 13) do b = b - 1; c = byte(s, b) end
    return sub(s, a, b)
end
M.trim = trim

function M.settings(raw)
    local problems, ignored = {}, {}
    if type(raw) ~= 'table' then problems[1] = 'the settings'; raw = {} end
    for k in pairs(raw) do if not KNOWN[k] then ignored[#ignored + 1] = tostring(k) end end
    sort(ignored)
    -- A value as text: booleans as written, numbers as JavaScript's String() writes them, a table as its JSON (never a
    -- valid value); blank is unset.
    local function get(name)
        local v = raw[name]
        if v == nil then return nil end
        local s
        if type(v) == 'string' then s = trim(v)
        elseif type(v) == 'number' then s = js_number(v)
        elseif type(v) == 'boolean' then s = v and 'true' or 'false'
        else s = json.encode(v) end
        if s == '' then return nil end
        return s
    end
    local function bool(name, dflt)
        local v = get(name)
        if v == nil then return dflt end
        local l = lower(v)
        if l == 'true' then return true end
        if l == 'false' then return false end
        problems[#problems + 1] = name
        return dflt
    end
    local function int(name, dflt, lo, hi)
        local v = get(name)
        if v == nil then return dflt end
        if not find(v, '^%d+$') or #v > 9 then problems[#problems + 1] = name; return dflt end
        local x = tonumber(v)
        if x < lo or x > hi then problems[#problems + 1] = name; return dflt end
        return x
    end
    local function one_of(name, dflt, allowed)
        local v = get(name)
        if v == nil then return dflt end
        local l = lower(v)
        for _, a in ipairs(allowed) do if a == l then return l end end
        problems[#problems + 1] = name
        return dflt
    end
    local c = { ignored = ignored }
    -- Monitor mode: every decision is made and logged, and none changes what the client gets.
    c.mode = one_of('enforcementMode', 'enforce', { 'enforce', 'monitor' })
    c.failOpen = bool('failOpen', false)
    c.onScanError = one_of('onScanError', 'block', { 'block', 'allow' })
    -- What gets read: user turns and tool results always; system (and developer) and assistant text only when listed.
    local roles, list = get('scanMessageRoles'), { 'user' }
    if roles ~= nil then
        local function add(r) for _, x in ipairs(list) do if x == r then return end end list[#list + 1] = r end
        for _, part in ipairs(split_commas(lower(roles))) do
            local r = trim(part)
            if r == 'system' or r == 'developer' then add('system')
            elseif r == 'assistant' then add('assistant')
            elseif r ~= 'user' and r ~= 'tool' then problems[#problems + 1] = 'scanMessageRoles'; break end
        end
    end
    c.scanRoles = list
    c.maxScanChars = int('maxScanChars', 100000, 1, 2097152)
    c.truncFailClosed = bool('truncationFailClosed', true)
    c.applyMask = bool('applyDlpMasking', false)
    -- A document given by reference (a file id, a file or document URL) is content the model reads and Prisma AIRS never
    -- sees: refused unless this is true, when the part is scanned as its JSON and the call goes on. onScanError and
    -- failOpen don't open it; monitor mode scans the rest and logs it.
    c.allowDocRefs = bool('allowDocumentReferences', false)
    -- How refusals are answered: native, or one status forced on every refusal to a client that doesn't stream.
    local bs = get('blockStatus')
    if bs == nil or lower(bs) == 'native' then c.blockMode = 'native'
    elseif find(bs, '^[1-5]%d%d$') then c.blockMode = bs
    else problems[#problems + 1] = 'blockStatus'; c.blockMode = 'native' end
    -- Names in the scan's metadata.
    local app = get('appName') or 'Gateway'
    if #app > 64 or not find(app, '^[A-Za-z0-9._%- ]+$') then problems[#problems + 1] = 'appName'; app = 'Gateway' end
    c.appName = app
    c.agentId = get('agentId') or ''
    c.agentVersion = M.sub(get('agentVersion') or '', 1, 100)
    -- The endpoint: one of Prisma AIRS's regional API hosts, so the key can't be sent anywhere else.
    local ep = lower(get('prismaAirsEndpoint') or M.DEFAULT_ENDPOINT)
    if ep ~= M.DEFAULT_ENDPOINT and not find(ep, '^service%-[a-z][a-z]%.api%.aisecurity%.paloaltonetworks%.com$') then
        problems[#problems + 1] = 'prismaAirsEndpoint'
        ep = M.DEFAULT_ENDPOINT
    end
    c.endpoint = ep
    c.scanUrl = 'https://' .. ep .. M.SCAN_PATH
    -- The security profile, by name or UUID.
    local profile = get('currentProfile')
    if profile == nil then problems[#problems + 1] = 'currentProfile' end
    c.profile = profile or ''
    c.problem = problems[1]
    c.message = c.problem and M.config_message(c.problem) or nil
    c.ok = c.problem == nil
    return c
end

-------------------------------------------------------------------------------------------------------------------
-- Reading OpenAI-compatible chat completions, the one format the guard reads: what each leg scans, the size limit,
-- and the scan body.
-------------------------------------------------------------------------------------------------------------------
M.MAX_BODY = 10485760                          -- bytes: a larger body is refused before it is parsed
M.MAX_FIELD_BYTES = 2097152                    -- the most UTF-8 bytes that Prisma AIRS takes in one field
M.APP_PREFIX = 'KrakenD-'                      -- app_name is KrakenD-<appName>, the <VENDOR>-<CUSTOMER_APP> form
M.DEFAULT_USER = 'krakend'                     -- app_user without a usable x-user-id
M.FORMAT = 'openai-chat'

local is_obj, is_arr = json.is_object, json.is_array
-- Whether s has more than max characters, whatever its bytes: at most max bytes is never more, over four times max bytes
-- always is (before any other work), and only between the two are the characters counted, each byte that is not part of
-- well-formed UTF-8 as one, and only until there are more than max.
local function over_chars(s, max)
    local n = #s
    if n <= max then return false end
    if n > 4 * max then return true end
    return chars_any(s, max) > max
end

function M.messages(leg)
    local req = leg ~= 'response'
    return {
        block = req and 'Request blocked by Prisma AIRS security policy.' or 'Response blocked by Prisma AIRS security policy.',
        refused = req and 'Prisma AIRS could not inspect this request, so it was not forwarded.' or 'Prisma AIRS could not inspect this response, so it was withheld.',
        failure = req and 'Prisma AIRS could not scan this request, so it was not forwarded.' or 'Prisma AIRS could not scan this response, so it was withheld.',
        key = 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.',
    }
end

-- A body passed as a Lua table tree, as this reader's JSON values: a table with keys 1..n only is an array, an empty
-- table is both an empty list and an empty object (EMPTY_MT), any other table an object; a value JSON has no word for is
-- null. Member order is lost (a Lua table has none), so an object's members come in sorted order. Two member names that
-- fold the same are duplicate keys, as the decoder finds them, and the folds are kept as the decoder keeps them.
local function from_table(v, depth)
    local tv = type(v)
    if tv == 'string' or tv == 'number' or tv == 'boolean' then return v end
    if tv ~= 'table' or v == NULL then return NULL end
    if jtype(v) then return v end
    if depth >= MAX_DEPTH then error({ [JSON_ERR] = 'nested too deeply' }, 0) end
    local count = 0
    for _ in pairs(v) do count = count + 1 end
    if count == 0 then return setmetatable({}, EMPTY_MT) end
    if count == #v then
        local a = setmetatable({}, ARRAY_MT)
        for i = 1, #v do a[i] = from_table(v[i], depth + 1) end
        return a
    end
    local order, folded = {}, {}
    local mt = { __jsontype = 'object', order = order }
    local o = setmetatable({}, mt)
    local keys = {}
    for k in pairs(v) do keys[#keys + 1] = k end
    sort(keys, function(a, b) return tostring(a) < tostring(b) end)
    for _, k in ipairs(keys) do
        local ks = tostring(k)
        local f = fold(ks)
        if folded[f] ~= nil and folded[f] ~= ks then error({ [JSON_ERR] = 'duplicate keys' }, 0) end
        folded[f] = ks
        if f ~= ks then
            if not mt.variants then mt.variants = {} end
            mt.variants[f] = ks
        end
        if rawget(o, ks) == nil then order[#order + 1] = ks end
        rawset(o, ks, from_table(v[k], depth + 1))
    end
    return o
end

-- ---- the bytes rule: is a string text to scan, or bytes to leave out? -----------------------------------------------
local B64_INDEX = {}
do
    local alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    for i = 1, 64 do B64_INDEX[byte(alphabet, i)] = i - 1 end
    B64_INDEX[45], B64_INDEX[95] = 62, 63        -- URL-safe - and _
end
-- Base64 (standard or URL-safe, padding optional, whitespace ignored) to bytes; nil when a character is not base64, or
-- when padding has more base64 after it. One pass over the bytes (no gsub over the whole of s), written out 2048 at a
-- time.
local B64_SPACE = { [32] = true, [9] = true, [10] = true, [11] = true, [12] = true, [13] = true }
local function b64_bytes(s, max_bytes)
    local out, pend, np, count, buf, bits, padded = {}, {}, 0, 0, 0, 0, false
    for i = 1, #s do
        local c = byte(s, i)
        if c == 61 then
            padded = true
        elseif not B64_SPACE[c] then
            local v = B64_INDEX[c]
            if not v or padded then return nil end
            buf = (buf * 64 + v) % 16777216
            bits = bits + 6
            if bits >= 8 then
                bits = bits - 8
                np, count = np + 1, count + 1
                pend[np] = floor(buf / 2 ^ bits) % 256
                if np == 2048 then out[#out + 1] = char(unpack(pend, 1, np)); np = 0 end
                if max_bytes and count >= max_bytes then break end
            end
        end
    end
    if np > 0 then out[#out + 1] = char(unpack(pend, 1, np)) end
    return concat(out)
end
local SIGNATURES = { '\137PNG', '\255\216\255', 'GIF8', '%PDF', 'PK\3\4', 'RIFF', 'ID3', '\31\139', 'BM', '\0\0\0' }
local function has_signature(b)
    for _, sig in ipairs(SIGNATURES) do if sub(b, 1, #sig) == sig then return true end end
    return false
end
local TEXT_WORDS = { 'json', 'xml', 'javascript', 'yaml', 'csv', 'svg', 'x-sh', 'x-python', 'x-www-form' }
local function is_text_type(mt)
    mt = lower(mt or '')
    if sub(mt, 1, 5) == 'text/' then return true end
    for _, w in ipairs(TEXT_WORDS) do if find(mt, w, 1, true) then return true end end
    return false
end
local LATIN1 = {}
for c = 128, 255 do LATIN1[char(c)] = utf8_char(c) end
-- Latin-1 bytes as UTF-8, a slice at a time.
local function latin1(b)
    if not find(b, '[\128-\255]') then return b end
    local out = {}
    for i = 1, #b, REPLACE_SLICE do out[#out + 1] = (string.gsub(sub(b, i, i + REPLACE_SLICE - 1), '[\128-\255]', LATIN1)) end
    return concat(out)
end
local function valid(b) return utf8_ok(b, 1, #b) end
local TOKEN_END = '[^%w!#%$&%^_%.%+%-]'             -- the end of a token ([%w!#$&^_.+-]+)
-- s without tabs and newlines, a slice at a time.
local function drop_tabs(s)
    if not find(s, '[\t\n\r]') then return s end
    local out = {}
    for i = 1, #s, REPLACE_SLICE do out[#out + 1] = (string.gsub(sub(s, i, i + REPLACE_SLICE - 1), '[\t\n\r]', '')) end
    return concat(out)
end
-- The scheme of a URL as a WHATWG URL parser (node's URL, a browser) reads it, in lowercase, or nil when v is not one: C0
-- control characters and spaces before it are skipped, and tabs and newlines in it are ignored.
local function url_scheme(v)
    if type(v) ~= 'string' then return nil end
    local c = find(v, ':', 1, true)             -- a scheme ends at the first ':' (a plain search: base64 has none)
    if not c then return nil end
    local a = run_end(v, 1, '[^%z\1- ]')
    local b = run_end(v, a + 1, '[^%w+.\t\n\r-]')
    if b + 1 ~= c then return nil end
    local s = lower(drop_tabs(sub(v, a + 1, b)))
    return find(s, '^%a') and s or nil
end
-- A data URI's head: 'data:' (the scheme as url_scheme reads it), a media type (no spaces), optional parameters,
-- ';base64' optionally, then a comma. Returns the comma's position, the media type and whether it says base64; nil when
-- s is not one.
local function data_uri(s)
    if url_scheme(s) ~= 'data' then return nil end
    local pos, mtype = find(s, ':', 1, true) + 1, ''
    local e1 = run_end(s, pos, TOKEN_END)                           -- token '/' token
    if e1 >= pos and byte(s, e1 + 1) == 47 then
        local e2 = run_end(s, e1 + 2, TOKEN_END)
        if e2 >= e1 + 2 then mtype = sub(s, pos, e2); pos = e2 + 1 end
    end
    while byte(s, pos) == 59 do                                     -- ';' token '=' value (no ';', ',' or space)
        local e = run_end(s, pos + 1, TOKEN_END)
        if e < pos + 1 or byte(s, e + 1) ~= 61 then break end
        pos = run_end(s, e + 2, '[;,%s]') + 1
    end
    local is64 = false
    if lower(sub(s, pos, pos + 6)) == ';base64' then is64 = true; pos = pos + 7 end
    if sub(s, pos, pos) ~= ',' then return nil end
    return pos, mtype, is64
end
-- decodeURIComponent: nil when a % is not followed by two hex digits or the bytes are not UTF-8. The pieces are joined
-- SLICE at a time, so a long run of escapes never holds a piece per byte.
local function percent_decode(p)
    if not find(p, '%', 1, true) then return valid(p) and p or nil end
    local parts, out, i, n = {}, {}, 1, #p
    while i <= n do
        local k = find(p, '%', i, true)
        if not k then out[#out + 1] = sub(p, i); break end
        if k > i then out[#out + 1] = sub(p, i, k - 1) end
        local h = sub(p, k + 1, k + 2)
        if not find(h, '^%x%x$') then return nil end
        out[#out + 1] = char(tonumber(h, 16))
        if #out >= SLICE then parts[#parts + 1] = concat(out); out = {} end
        i = k + 3
    end
    parts[#parts + 1] = concat(out)
    local d = concat(parts)
    return valid(d) and d or nil
end
-- Whether b64_bytes reads s (only base64 and spaces; after the first '=', only '=' and spaces), checked without decoding.
local function b64_ok(s)
    if find(s, '[^%w%+/_%-=\t\n\v\f\r ]') then return false end
    local eq = find(s, '=', 1, true)
    return not eq or not find(s, '[^=\t\n\v\f\r ]', eq)
end
-- Whether the first bytes of a longer text show it is not UTF-8, whatever follows: a bad sequence ending before the last
-- three bytes (one cut there may go on past them).
local function not_utf8_start(h)
    local k = find(h, '[\128-\255]')
    while k do
        local cp, len = utf8_at(h, k)
        if not cp then return #h - k >= 3 end
        k = find(h, '[\128-\255]', k + len)
    end
    return false
end
local function bytes_rule(s)
    local comma, mtype, is64 = data_uri(s)
    if comma and not over_chars(sub(s, 1, comma), 262) then              -- a head of at most 262 characters
        local head, payload = sub(s, 1, comma), sub(s, comma + 1)
        local mt = mtype ~= '' and mtype or 'text/plain'
        if not is64 then
            local d = percent_decode(payload)
            return 'text', d and (head .. d) or s
        end
        -- Bytes that are not UTF-8 from the start, in a type that isn't text, are never text: they are decoded only that
        -- far (gopher-lua decodes about 2 MB of base64 a second), once the whole payload is known to be base64.
        if not is_text_type(mt) and b64_ok(payload) then
            local first = b64_bytes(payload, 64)
            if not_utf8_start(first) then                               -- base64 is ASCII: a character a byte
                return 'text', has_signature(first) and (head .. '<binary, ' .. #payload .. ' characters>') or s
            end
        end
        local b = b64_bytes(payload)
        if not b then return 'text', s end
        if valid(b) then return 'text', head .. b end                   -- UTF-8 is always text
        if is_text_type(mt) then return 'text', head .. latin1(b) end
        if has_signature(b) then return 'text', head .. '<binary, ' .. M.chars(payload) .. ' characters>' end
        return 'text', s
    end
    -- Long base64 is left out only when it isn't UTF-8 and starts with a known binary signature; anything else is text.
    local e = #s >= 256 and run_end(s, 1, '[^%w%+/_%-\r\n]') or 0    -- [%w+/_\r\n-]+ then at most '=='
    if e >= 1 and #s - e <= 2 and sub(s, e + 1) == rep('=', #s - e) then
        local head = b64_bytes(sub(s, 1, 64), 32)
        if head and has_signature(head) then
            if not_utf8_start(head) then return 'skip', '' end            -- s is base64 throughout: never UTF-8
            local all = b64_bytes(s)
            if all and not valid(all) then return 'skip', '' end
        end
    end
    return 'text', s
end
M.bytes_rule = bytes_rule

-- A value as JSON text, every string judged by the bytes rule: binary payloads become a placeholder, encoded text is
-- shown decoded. Keys stay, so a key carrying text is scanned too.
local DATA_KEYS = { data = true, file_data = true, b64_json = true, bytes = true, image_data = true, audio_data = true, blob = true }
local function fix(v, key)
    if type(v) == 'string' then
        if url_scheme(v) == 'data' or (DATA_KEYS[key] and M.chars(v) >= 256) then
            local kind, text = bytes_rule(v)
            if kind == 'skip' then return '<binary, ' .. M.chars(v) .. ' characters>' end
            return text
        end
        return v
    end
    if jtype(v) == 'empty' then return v end                          -- written as {}, as an empty object
    if is_arr(v) then
        local a = setmetatable({}, ARRAY_MT)
        for i = 1, #v do a[i] = fix(v[i], key) end
        return a
    end
    if is_obj(v) then
        local order = {}
        local o = setmetatable({}, { __jsontype = 'object', order = order })
        for _, k in ipairs(object_keys(v)) do order[#order + 1] = k; rawset(o, k, fix(rawget(v, k), k)) end
        return o
    end
    return v
end
local function json_text(v)
    if type(v) == 'string' then return v end
    return json.encode_text(fix(v, ''))
end
M.json_text = json_text
-- Whether y, the member k of o, is an encrypted or signed value, which only its provider reads: a signature, or the data
-- beside a type that says encrypted or redacted, as one long run of base64 characters. A sentence there is text.
local function sealed(o, k, y)
    if type(y) ~= 'string' or #y < 64 or (k ~= 'signature' and k ~= 'data') then return false end
    local ty = k == 'signature' and 'encrypted' or rawget(o, 'type')
    if type(ty) ~= 'string' or not (find(ty, 'encrypted', 1, true) or find(ty, 'redacted', 1, true)) then return false end
    return not find(y, '[^%w+/_=%-]')
end
-- prefix .. json_text(v) for v that is not a string, or, when that is more than want characters, at least want of its
-- first characters (of its last, with from_end). It is written piece by piece from that end and the rest is never
-- written: a number past 1e15 or under 1e-4 takes microseconds to write, and a body may hold MAX_VALUES of them. said is
-- for a model's reasoning: the texts of it read already, which go as a note, as encrypted values do.
local function json_text_upto(v, prefix, want, from_end, said)
    local pieces, count = {}, 0
    local function put(s, n) pieces[#pieces + 1] = s; count = count + (n or #s) end
    local function walk(x, depth, key)
        if count >= want then return end
        local jt = type(x) == 'table' and x ~= NULL and jtype(x) or nil
        if jt == nil then                                               -- not a list or an object: written whole
            if said and type(x) == 'string' and said[x] then x = '<text, read above>' end
            local s = encode(fix(x, key), depth, false)
            put(s, type(x) ~= 'number' and M.chars(s) or nil)
            return
        end
        if depth > MAX_DEPTH * 2 then error('nested too deeply to write as JSON', 0) end
        local list = jt == 'array'                                      -- else an object, or an empty table, '{}'
        local keys = not list and object_keys(x) or nil
        local n = list and #x or #keys
        put(list and (from_end and ']' or '[') or (from_end and '}' or '{'))
        for j = 1, n do
            if count >= want then return end
            local i = from_end and n + 1 - j or j
            if j > 1 then put(',') end
            if list then
                walk(x[i], depth + 1, key)
            else
                local k = keys[i]
                local y, name = rawget(x, k), encode_string(tostring(k), false)
                if said and sealed(x, k, y) then y = '<encrypted, ' .. #y .. ' characters>' end
                if from_end then
                    walk(y, depth + 1, k)
                    if count >= want then return end
                    put(':'); put(name, M.chars(name))
                else
                    put(name, M.chars(name)); put(':'); walk(y, depth + 1, k)
                end
            end
        end
        if count < want then put(list and (from_end and '[' or ']') or (from_end and '{' or '}')) end
    end
    if not from_end then put(prefix, M.chars(prefix)) end
    walk(v, 0, '')
    if from_end then
        if count < want then put(prefix, M.chars(prefix)) end
        local n = #pieces
        for i = 1, floor(n / 2) do pieces[i], pieces[n + 1 - i] = pieces[n + 1 - i], pieces[i] end
    end
    return concat(pieces)
end

-- ---- escapes --------------------------------------------------------------------------------------------------------
-- JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and
-- \uXXXX and \/ go as the characters they stand for: the scan gets a text as the model reads it. A terminal's colour
-- code, which ends in a letter too, is read in the same way.

-- Whether what stands at byte i of s would run into the letter of an escape right before it: anything but white space, a
-- quote or another escape, unless that one is a \uXXXX, which is read as its character.
local function joins(s, i)
    local c = byte(s, i)
    if c == 92 then return byte(s, run_end(s, i, '[^\\]') + 1) == 117 end
    return c ~= nil and c ~= 34 and c ~= 32 and (c < 9 or c > 13)
end
-- A terminal's colour code whose [ stands at byte i of s, behind its ESC: the byte of the letter it ends with, or nil.
local function colour_end(s, i)
    if byte(s, i) ~= 91 then return nil end
    local e = run_end(s, i + 1, '[^%d;:?]') + 1
    local c = byte(s, e)
    return c and ((c >= 65 and c <= 90) or (c >= 97 and c <= 122)) and e or nil
end
-- The character of a \uXXXX escape (cp is its number, i the byte after it), and the byte after what was read. Half a pair
-- takes its other half, which has backslashes of its own; alone it is U+FFFD.
local function escaped(s, cp, i)
    if cp >= 0xD800 and cp <= 0xDBFF then
        local e = run_end(s, i, '[^\\]')
        local lo = e >= i and byte(s, e + 1) == 117 and sub(s, e + 2, e + 5) or ''
        lo = find(lo, '^[dD][c-fC-F]%x%x$') and tonumber(lo, 16) or nil
        if lo then return utf8_char(0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)), e + 6 end
    end
    if cp >= 0xD800 and cp <= 0xDFFF then cp = 0xFFFD end
    return utf8_char(cp), i
end
-- JSON text with every character that needs no escape as itself: a / for \/ and its character for \uXXXX, \" and \\ for a
-- quote's and a backslash's. An ESC is \u001b, however it was written. It is still JSON.
local function characters(s)
    local i, from, out = find(s, '\\', 1, true), 1, {}
    while i do
        local c, after, upto, put = byte(s, i + 1), i + 2, i - 1, nil   -- upto: the last byte that stays; put: what follows it
        if c == 47 then
            put = '/'
        elseif c == 117 then
            local cp = tonumber(sub(s, i + 2, i + 5), 16)
            after = i + 6
            if cp == 27 then put = '\\u001b'
            elseif cp >= 32 then
                if cp == 34 or cp == 92 then upto = i end
                put, after = escaped(s, cp, after)
            end
        end
        if put then out[#out + 1] = sub(s, from, upto); out[#out + 1] = put; from = after end
        i = find(s, '\\', after, true)
    end
    if from == 1 then return s end
    out[#out + 1] = sub(s, from)
    return concat(out)
end
-- Such a text with a space after \n, \r, \t, \b, \f and a control character's \u00XX where the next character would run into it. A
-- colour code stays as it is: what stands around it is read once more without it. It is still JSON, and hardly longer.
local function apart(s)
    local i, from, out = find(s, '\\', 1, true), 1, {}
    while i do
        local c, after = byte(s, i + 1), i + 2
        local parted = c ~= 34 and c ~= 92
        if c == 117 then
            after = i + 6
            local code = sub(s, i + 2, i + 5) == '001b' and colour_end(s, after) or nil
            if code then after, parted = code + 1, false end
        end
        if parted and joins(s, after) then
            out[#out + 1] = sub(s, from, after - 1); out[#out + 1] = ' '; from = after
        end
        i = find(s, '\\', after, true)
    end
    if from == 1 then return s end
    out[#out + 1] = sub(s, from)
    return concat(out)
end
-- Whether all of s is JSON (a list, an object or a string), with an escape in it.
local function json_with_escapes(s)
    if not find(s, '\\', 1, true) then return false end
    local c = byte(s, run_end(s, 1, '[^ \t\r\n]') + 1)
    if c ~= 91 and c ~= 123 and c ~= 34 then return false end
    local v, err = json.decode(s)
    return v ~= nil or err == 'duplicate keys'
end
-- What stands around the escapes of any other text, with those escapes read, or nil when there are none to read: \uXXXX and
-- \/; a break whose letter the next character would run into, however many backslashes stand before it (JSON in JSON); and a
-- colour code, its ESC as it is or as \u001b, where something would run into it, or right behind a letter, a digit or another
-- code that is read: it is taken out. AROUND characters on each side; places that meet are one, others are joined with a line
-- break. deep: s is JSON whose own escapes are read, so only its colour codes and the escapes inside its texts count (two
-- backslashes or more). shown: a masked copy of s, with as many characters: what is read is found in s and taken from there.
-- One pass: every run of backslashes is walked twice at most, and no character is counted more than a few times.
local AROUND = 256
local BREAKS = { [110] = '\n', [114] = '\r', [116] = '\t', [98] = '\b', [102] = '\f' }
local DIGIT, WORD = {}, { [95] = true }                                  -- by byte: a digit; a letter or _, of ASCII
for c = 48, 57 do DIGIT[c] = true end
for c = 65, 90 do WORD[c], WORD[c + 32] = true, true end
-- The first byte of the AROUND characters before byte k of s. Each step takes as many bytes as characters are still wanted,
-- which hold that many at most, and counts them.
local function before(s, k)
    local left = AROUND
    while left > 0 and k > 1 do
        local a = math.max(1, k - left)
        left = left - M.chars(sub(s, a, k - 1))
        k = a
    end
    return k
end
-- The byte behind the n characters of s that start at byte k.
local function skip(s, k, n)
    local size = #s
    while n > 0 and k <= size do
        local b = math.min(size, k + n - 1)
        n = n - M.chars(sub(s, k, b))
        k = b + 1
    end
    local c = byte(s, k)
    while c and c >= 128 and c < 192 do k = k + 1; c = byte(s, k) end   -- the rest of the last character
    return k
end
local function read_once(s, deep, shown)
    local mark, code_mark, lead = deep and '\\\\' or '\\', deep and '\\u001b[' or '\27[', deep and 6 or 1
    local slash, esc = find(s, mark, 1, true), find(s, code_mark, 1, true)
    local out, last, tail, coded = {}, nil, nil, false                  -- the last byte of the last escape read, the last one put, whether it was a code
    local at, there = 1, 1                                              -- the same place in s and in shown
    -- Puts bytes a to b of s, or what they read as: read, or its characters as shown has them when it masks any of them.
    local function put(a, b, read)
        if b < a or read == '' then return end
        local piece = read or sub(s, a, b)
        tail = byte(piece, -1)
        if shown then
            there = skip(shown, there, M.chars(sub(s, at, a - 1)))
            local stop = skip(shown, there, M.chars(sub(s, a, b)))
            local as = sub(shown, there, stop - 1)
            if not read then piece = as elseif as ~= sub(s, a, b) then piece = M.first_chars(as, M.chars(read)) end
            at, there = b + 1, stop
        end
        out[#out + 1] = piece
    end
    local function meets(k)                                             -- whether the place before byte k meets the one behind last
        local bytes = k - last - 1
        return bytes <= 2 * AROUND or (bytes <= 8 * AROUND and M.chars(sub(s, last + 1, k - 1)) <= 2 * AROUND)
    end
    while slash or esc do
        local i = slash and (not esc or slash < esc) and slash or esc
        local e, after, read, code = i, i + 1, nil, nil                 -- e: the last of its backslashes
        if i == esc then
            code = colour_end(s, i + lead)
            after = i + lead
        else
            e = run_end(s, i, '[^\\]')
            local c = byte(s, e + 1)
            after = e + 1
            if c == 117 then
                local hex = sub(s, e + 2, e + 5)
                if find(hex, '^%x%x%x%x$') then
                    local cp = tonumber(hex, 16)
                    after = e + 6
                    if cp == 27 then code = colour_end(s, after) end
                    if not code or code - after > 41 then read, after = escaped(s, cp, after) end
                end
            elseif c == 47 then
                read, after = '/', e + 2
            elseif c and BREAKS[c] and joins(s, e + 2) then
                read, after = BREAKS[c], e + 2
            end
        end
        if code and code - after <= 41 then                             -- a longer one is none
            after = code + 1
            local prev, again = byte(s, i - 1), last == i - 1
            if again then prev = tail end
            local joined, following = joins(s, after), byte(s, after)
            if joined or (again and coded) or WORD[prev] or DIGIT[prev] or (prev or 0) >= 128 then
                -- It parts a word from what would run into it, and a number from a word; digits on both sides are one number.
                read = joined and (WORD[prev] or (DIGIT[prev] and WORD[following])) and ' ' or ''
            end
        else
            code = nil
        end
        if read then
            -- 1, 2, 4 ... backslashes are one escape, written at some depth of JSON in JSON; of any other number, one is the
            -- text's own.
            local run = e - i + 1
            while run % 2 == 0 do run = run / 2 end
            if run > 1 then read = '\\' .. read end
            if last and meets(i) then
                put(last + 1, i - 1)
            else
                if last then put(last + 1, skip(s, last + 1, AROUND) - 1); out[#out + 1] = '\n' end
                put(before(s, i), i - 1)
            end
            put(i, after - 1, read)
            last, coded = after - 1, code ~= nil
        end
        if slash and slash < after then slash = find(s, mark, after, true) end
        if esc and esc < after then esc = find(s, code_mark, after, true) end
    end
    if not last then return nil end
    put(last + 1, skip(s, last + 1, AROUND) - 1)
    return concat(out)
end
-- The same, and since a backslash can be written as an escape itself, what came out is read once more, four times at most.
local function reread(s, deep, shown)
    local out, r = {}, nil
    repeat
        local first = deep and #out == 0
        r = read_once(s, first, shown)
        out[#out + 1] = r
        if shown then s, shown = read_once(s, first), r else s = r end
    until not r or #out == 4
    return #out > 0 and concat(out, '\n') or nil
end
-- Whether every character of got is the one of sent, or the one of again, at that place: three texts with as many characters.
local function same(got, sent, again)
    local a, b, c, step = 1, 1, 1, AROUND
    while a <= #got do
        local i, j, k = skip(got, a, step), skip(sent, b, step), skip(again, c, step)
        local x = sub(got, a, i - 1)
        if x == sub(sent, b, j - 1) or x == sub(again, c, k - 1) then
            a, b, c, step = i, j, k, math.min(AROUND, step * 2)
        elseif step > 1 then
            step = step / 2
        else
            return false
        end
    end
    return true
end

-- ---- segments: one piece of text to scan; `holder` and `key` say where it sits when the text is one whole string
-- field (the object or array that holds it, and its name or index), so it can be masked (json.span finds its bytes).
-- Synthesized text (tool calls, JSON renderings) has no holder and is never rewritten. prefix: what the guard put before it.
local function seg(out, text, role, holder, key, prefix)
    if type(text) ~= 'string' or not find(text, '%S') then return end
    out[#out + 1] = { text = text, role = role, holder = holder, key = key, maskable = holder ~= nil, prefix = prefix or '' }
end
-- A value's JSON text (after prefix) as a segment: written when the leg's text is put together (assemble), and only as
-- far as the scan reads it.
local function seg_json(out, v, role, prefix, said)
    out[#out + 1] = { lazy = true, value = v, prefix = prefix or '', role = role, maskable = false, said = said }
end
-- A segment's text as the scan gets it, and what reading its escapes adds, or nil. JSON as a whole that is never rewritten has
-- its own escapes read in place; any other text goes as it was sent.
local function as_read(s)
    local body = s.prefix ~= '' and sub(s.text, #s.prefix + 1) or s.text
    if s.maskable or not (s.lazy or json_with_escapes(body)) then return s.text, reread(s.text) end
    local shown = s.prefix .. apart(characters(body))
    return shown, reread(shown, not find(s.prefix, '[\\\27]'))
end
local function truthy(v) return v ~= nil and v ~= NULL and v ~= false and v ~= '' and v ~= 0 end
-- A value as JavaScript's String() writes it, for a tool name or a part's value that is not a string: a list as its
-- members joined with commas (null as nothing), an object as [object Object], a number as JavaScript writes it.
local function js_string(v)
    local tv = type(v)
    if tv == 'string' then return v end
    if tv == 'number' then return js_number(v) end
    if tv == 'boolean' then return v and 'true' or 'false' end
    if v == nil or v == NULL then return 'null' end
    if is_arr(v) then
        local parts = {}
        for i = 1, #v do
            local x = v[i]
            parts[i] = (x == nil or x == NULL) and '' or js_string(x)
        end
        return concat(parts, ',')
    end
    return '[object Object]'
end
-- A member the reader reads, by its name k (lowercase ASCII, so its own fold). When o has no member named k but has one
-- whose name differs only in letter case (or U+017F, U+212A, U+0130, U+0131), a Go or ASP.NET backend reads that one as k:
-- the body can't be read (CASE_ERR carries the member's name). Objects only the client defines (tool parameter schemas,
-- response_format, metadata) are never read by name, so their names are free.
local CASE_ERR = {}
local function get(o, k)
    local v = rawget(o, k)
    if v == nil then
        local other = json.variant(o, k)
        if other then error({ [CASE_ERR] = other }, 0) end
    end
    return v
end
-- A member name for a message: printable ASCII as it is, any other character as a \u escape (two for a character past
-- U+FFFF, as UTF-16 counts it), a byte that is not UTF-8 as the escape of U+FFFD.
local function printable(k)
    local out, i, n = {}, 1, #k
    while i <= n do
        local a = find(k, '[^\32-\126]', i)
        if not a then out[#out + 1] = sub(k, i); break end
        if a > i then out[#out + 1] = sub(k, i, a - 1) end
        local cp, len = utf8_at(k, a)
        if not cp then cp, len = 0xFFFD, 1 end
        if cp >= 0x10000 then
            local w = cp - 0x10000
            out[#out + 1] = fmt('\\u%04x\\u%04x', 0xD800 + floor(w / 0x400), 0xDC00 + w % 0x400)
        else
            out[#out + 1] = fmt('\\u%04x', cp)
        end
        i = a + len
    end
    return concat(out)
end
M.printable = printable
local function case_reason(k) return 'a member name differs only in letter case: ' .. printable(k) end
-- A reader's segments, or nil and why the body can't be read.
local function read_with(reader, b, opt)
    local ok, out, e, more = pcall(reader, b, opt)
    if ok then return out, e, more end
    if type(out) == 'table' and out[CASE_ERR] then return nil, case_reason(out[CASE_ERR]) end
    error(out, 0)
end
-- A tool call as a segment, 'tool <name>: <arguments>': arguments that are not a string as their JSON.
local function tool_call(out, name, args)
    local head = 'tool ' .. (truthy(name) and js_string(name) or 'unknown') .. ': '
    if type(args) == 'string' or args == nil then seg(out, head .. (args or ''), 'assistant', nil, nil, head) else seg_json(out, args, 'assistant', head) end
end
local function tool_calls(m, out)
    local tcs = get(m, 'tool_calls')
    if is_arr(tcs) then
        for i = 1, #tcs do
            local tc = tcs[i]
            if is_obj(tc) then
                local f = get(tc, 'function')
                if truthy(f) then tool_call(out, is_obj(f) and get(f, 'name') or nil, is_obj(f) and get(f, 'arguments') or nil) end
                local cu = get(tc, 'custom')
                if truthy(cu) then tool_call(out, is_obj(cu) and get(cu, 'name') or nil, is_obj(cu) and get(cu, 'input') or nil) end
            end
        end
    end
    local fc = get(m, 'function_call')
    if truthy(fc) then tool_call(out, is_obj(fc) and get(fc, 'name') or nil, is_obj(fc) and get(fc, 'arguments') or nil) end
end
-- What a model says it thought, under the names that APIs and gateways use: as it is, or its JSON when it is no text. Never
-- rewritten. Gateways send one text under several names: it is read once (said).
local function thoughts(m, out)
    local said = {}
    for _, k in ipairs({ 'reasoning_content', 'reasoning', 'reasoning_details', 'thinking_blocks' }) do
        local v = get(m, k)
        if type(v) == 'string' then
            if not said[v] then seg(out, v, 'assistant') end
            said[v] = find(v, '%S') ~= nil                              -- seg leaves a blank text out
        elseif type(v) == 'table' and v ~= NULL and next(v) ~= nil then
            seg_json(out, v, 'assistant', nil, said)
        end
    end
end
local function role_of(r)
    if r == 'system' or r == 'developer' then return 'system' end
    if r == 'assistant' then return 'assistant' end
    if r == 'tool' or r == 'function' then return 'tool' end
    return 'user'
end
local function is_text_part(p)
    local ty = get(p, 'type')
    if ty == 'text' or ty == 'refusal' then return true end
    if type(ty) == 'string' and find(ty, '_text$') then return true end
    return ty == nil and (type(get(p, 'text')) == 'string' or type(get(p, 'refusal')) == 'string')
end
-- How a content part gives a document by reference instead of inline, or nil: a "file" part's file_id or file_url, or
-- a URL (any scheme but data:) as its file_data, in its nested file object or on the part itself (Mistral's file part
-- has no nested object); the same members of an "input_file" part (the Responses API's file part, which gateways that
-- translate between the two APIs take); a "document_url" part's URL (Mistral's document part), unless it is a data:
-- URL; and Anthropic's forms, since a body with no top-level system is read here as chat: a "document" block whose
-- source is a URL or a file id, and a "container_upload" block's file id.
local function given(v) return v ~= nil and v ~= NULL end
local function by_reference(p)
    local ty, f = get(p, 'type'), nil
    if ty == 'document_url' then
        local u = get(p, 'document_url')
        if given(u) and url_scheme(u) ~= 'data' then return 'a document URL' end
        return nil
    end
    if ty == 'document' then
        local src = get(p, 'source')
        local st = is_obj(src) and get(src, 'type') or nil
        if st == 'url' and given(get(src, 'url')) then return 'a document URL' end
        if st == 'file' and given(get(src, 'file_id')) then return 'a file id' end
        return nil
    end
    if ty == 'container_upload' then return given(get(p, 'file_id')) and 'a file id' or nil end
    if ty ~= 'file' and ty ~= 'input_file' then return nil end
    if ty == 'file' then f = get(p, 'file') end
    -- A "file" part's nested file object first, then the part itself.
    for _, o in ipairs(is_obj(f) and { f, p } or { p }) do
        local id, url = get(o, 'file_id'), get(o, 'file_url')
        if given(id) then return 'a file id' end
        if given(url) then return 'a file URL' end
        local scheme = url_scheme(get(o, 'file_data'))
        if scheme and scheme ~= 'data' then return 'a file URL' end
    end
    return nil
end
-- What the model reads that Prisma AIRS can't, kept in refs.why (the first one met), on the request leg: a document by
-- reference, unless allowDocumentReferences (refs.allow), and a part with no type, whatever the settings. Either part is
-- still read, as its JSON, for monitor mode, which scans the rest; read_request refuses the leg otherwise. refs.assistant:
-- whether assistant turns are scanned.
local function hold(refs, why) if not refs.why then refs.why = why end end
-- c is the content; holder and key say where it sits (the message, 'content'); refs as above, nil on the reply leg.
local function content_of(c, role, holder, key, out, refs)
    if c == nil or c == NULL then return nil end
    if type(c) == 'string' then seg(out, c, role, holder, key); return nil end
    if not is_arr(c) then return 'a content is neither a string nor a list' end
    for j = 1, #c do
        local p = c[j]
        if type(p) == 'string' then
            seg(out, p, role, c, j)
        elseif not is_obj(p) then
            return 'a content part is not an object'
        elseif refs and type(get(p, 'type')) ~= 'string' and next(p) ~= nil then
            -- OpenAI requires a type: a part without one is a shape this reader does not know (a Bedrock Converse document
            -- block sent to a chat API, say), which a backend may read as a document. An empty part holds nothing.
            hold(refs, 'a content part has no type')
            seg_json(out, p, role)
        elseif is_text_part(p) then
            local k = type(get(p, 'text')) == 'string' and 'text' or 'refusal'
            local v = get(p, k)
            -- Any value but null is scanned as String() writes it: a refusal of 4111111111111111 is text to scan. It has
            -- no string token, so a mask of it can't be written back and becomes a block.
            if v ~= nil and v ~= NULL and type(v) ~= 'string' then v = js_string(v) end
            seg(out, v, role, p, k)
        else
            if refs and not refs.allow then
                local what = by_reference(p)
                if what then hold(refs, 'it gives a document by reference: ' .. what) end
            end
            seg_json(out, p, role)                                 -- images, audio, files: their JSON, bytes left out
        end
    end
    return nil
end
local function chat_request(b, refs)
    if not is_obj(b) then return nil, 'the body is not a JSON object' end
    local msgs = get(b, 'messages')
    if not is_arr(msgs) then return nil, 'messages is not a list' end
    local out = {}
    for i = 1, #msgs do
        local m = msgs[i]
        if not is_obj(m) then return nil, 'a message is not an object' end
        local role = role_of(get(m, 'role'))
        seg(out, get(m, 'name'), role, m, 'name')                     -- the model reads it
        local e = content_of(get(m, 'content'), role, m, 'content', out, refs)
        if e then return nil, e end
        if role == 'assistant' then
            seg(out, get(m, 'refusal'), 'assistant', m, 'refusal')
            if refs.assistant then thoughts(m, out) end
            tool_calls(m, out)
        end
    end
    return out
end
local function nonempty(v) return is_arr(v) and #v > 0 end
local function chat_reply(b)
    local choices = is_obj(b) and get(b, 'choices') or nil
    if not is_arr(choices) then return nil, 'the reply has no choices list' end
    local out, fixed = {}, false
    for i = 1, #choices do
        local ch = choices[i]
        if not is_obj(ch) then return nil, 'a choice is not an object' end
        seg(out, get(ch, 'text'), 'assistant', ch, 'text')
        local m = get(ch, 'message')
        if is_obj(m) then
            local e = content_of(get(m, 'content'), 'assistant', m, 'content', out)
            if e then return nil, e end
            seg(out, get(m, 'refusal'), 'assistant', m, 'refusal')
            thoughts(m, out)
            local au = get(m, 'audio')                              -- an audio reply's text: never rewritten
            if is_obj(au) then seg(out, get(au, 'transcript'), 'assistant') end
            local an = get(m, 'annotations')                        -- cited URLs
            if nonempty(an) then seg_json(out, an, 'assistant') end
            local cx = get(m, 'context')                            -- Azure OpenAI On Your Data
            if is_obj(cx) then seg_json(out, cx, 'assistant') end
            tool_calls(m, out)
        end
    end
    for i = 1, #choices do
        local lp = get(choices[i], 'logprobs')
        if is_obj(lp) and (nonempty(get(lp, 'content')) or nonempty(get(lp, 'refusal')) or nonempty(get(lp, 'tokens'))) then fixed = true end
    end
    return out, nil, fixed
end

-- Segments joined with "\n", with where each one sits (in characters), for exact masking. A segment's JSON is written
-- here, starting from the end of the text the leg keeps (newest: a prompt keeps its newest part, a reply its first), and
-- only until that text is past max characters, when the leg is refused or cut to max characters either way (over). used
-- counts the text so far and a "\n" after it; a segment's JSON met once the text so far is past max is left out.
-- Within max, each text is followed by what reread makes of its escapes (from: the place in the map of the text it was made
-- of). max counts the texts as they were sent, not what reading them adds, unless that takes them past the bytes that Prisma
-- AIRS takes: then the leg is over the limit too.
local function wanted(s, roles)
    if s.role == 'user' or s.role == 'tool' then return true end
    for _, r in ipairs(roles) do if r == s.role then return true end end
    return false
end
local function assemble(segs, all, roles, max, newest)
    local used, n = 0, #segs
    for j = 1, n do
        local s = segs[newest and n + 1 - j or j]
        if all or wanted(s, roles) then
            if s.lazy then s.text = used <= max + 1 and json_text_upto(s.value, s.prefix, math.max(1, max + 1 - used), newest, s.said) or '' end
            if used <= max + 1 then used = used + M.chars(s.text) + 1 end
        end
    end
    -- own: the texts without what reading them adds; bytes: theirs, with the line breaks between them
    local over, text, map, pos, own, bytes = used > max + 1, {}, {}, 0, {}, -1
    local function add(piece, s, from)
        local len, maskable = M.chars(piece), s.maskable and not from
        map[#map + 1] = { holder = s.holder, key = s.key, start = pos, len = len, maskable = maskable,
                          orig = (not maskable) and piece or nil, from = from }
        text[#text + 1] = piece
        pos = pos + len + 1
    end
    for _, s in ipairs(segs) do
        if (all or wanted(s, roles)) and s.text ~= '' then
            own[#own + 1] = s.text
            bytes = bytes + #s.text + 1
            if not over then
                local shown, more = as_read(s)
                add(shown, s)
                if more then add(more, s, #map) end
            end
        end
    end
    text = concat(text, '\n')
    if over or (#text > M.MAX_FIELD_BYTES and bytes <= M.MAX_FIELD_BYTES) then return { text = concat(own, '\n'), over = true } end
    return { text = text, map = map }
end

-- ---- one leg's plan ------------------------------------------------------------------------------------------------
local function new_plan(leg, cfg)
    return { leg = leg, mode = cfg.mode, format = M.FORMAT, stream = 'none', model = '', bodyModel = '', route = 'scan', refuse = nil,
             note = '', readNote = '', readGap = '', segments = nil, promptContext = '', promptVerdict = '', streamSeen = false, status = nil,
             txnId = '', sessionId = '', appUser = M.DEFAULT_USER, agentId = '', raw = '', spans = nil, noRaw = false, reqEmpty = true,
             declared = false, scanBody = nil, chars = 0, answered = false }
end
-- A gap: refused, unless onScanError=allow lets it pass, logged.
local function gap(p, cfg, message)
    if cfg.onScanError == 'allow' then p.route = 'pass'; p.note = 'gap allowed: ' .. message; return p end
    p.route = 'refuse'
    p.refuse = p.refuse or { kind = 'refused', message = message }
    return p
end
local function refuse_config(p, cfg) p.route = 'refuse'; p.refuse = { kind = 'config', message = cfg.message }; return p end
-- A refusal onScanError=allow does not open (failOpen covers scanner failures only): a body this reader does not read,
-- told apart by the body the client chooses, so letting it pass would let a client turn both scans off; a document given
-- by reference, which only allowDocumentReferences lets through; and a content part with no type. Monitor mode still
-- passes them, logged.
local function refuse_always(p, message) p.route = 'refuse'; p.refuse = { kind = 'refused', message = message }; return p end

-- A header's value, its name in any letter case; '' when absent. h is a function name -> value.
local function header(h, name)
    local v = h and h(name)
    if v == nil or v == NULL then return '' end
    if type(v) == 'table' then
        local parts = {}
        for i = 1, #v do parts[i] = tostring(v[i]) end
        v = concat(parts, ', ')
    end
    return trim(tostring(v))
end
-- The first value Prisma AIRS accepts as an id: never cut; one over 100 characters, or not printable ASCII, is skipped.
local function first_id(values)
    for _, v in ipairs(values) do
        if v ~= '' and #v <= 100 and find(v, '^[\33-\126]+$') then return v end
    end
    return ''
end
-- A member named __proto__ anywhere: a JavaScript reader of the same bytes (a backend, a client) may take it for a
-- prototype, so such a body can't be inspected.
local function proto_member(v)
    if type(v) ~= 'table' or v == NULL then return false end
    for k, x in pairs(v) do
        if k == '__proto__' or proto_member(x) then return true end
    end
    return false
end
-- The body as values: raw text decoded by the core, or a body passed as a table (no raw text then). KrakenD always
-- hands the body over as text (krakend.lua's body_of); only the tests pass a table.
local READ_ERR = { ['not JSON'] = 'its body is not JSON', ['duplicate keys'] = 'it has duplicate JSON keys',
                   ['invalid UTF-8'] = 'its body is not UTF-8', ['nested too deeply'] = 'it is nested too deeply',
                   ['too complex'] = 'it has too many very large or very small numbers',
                   ['too many values'] = 'it has too many JSON values' }
local function body_value(raw)
    if type(raw) == 'table' then
        local ok, v = pcall(from_table, raw, 0)
        if not ok then
            if type(v) == 'table' and v[JSON_ERR] then return nil, v[JSON_ERR], nil, true end
            error(v, 0)
        end
        return v, nil, nil, true
    end
    local v, err, spans, tree = json.decode(raw)
    return v, err, spans, false, tree
end
-- What is known of a body this reader refuses, so the refusal can still come in the client's format: a body with
-- duplicate keys was parsed all the same (the later of two members wins, as JSON.parse keeps it, in the tree decode hands
-- back), and a body passed as a table keeps its top level. Any other body that can't be decoded names no stream and no
-- model: reading it again only for the refusal's shape would cost a second pass over a body that is being refused.
local function refusal_view(raw, berr, tree)
    if type(raw) == 'table' then return raw end
    if berr == 'duplicate keys' then return tree end
    return nil
end
local function member(t, k)
    if type(t) == 'table' and t ~= NULL then return rawget(t, k) end
    return nil
end

-- Whether o has a member named k, in any letter case (as a backend that ignores case finds it).
local function has(o, k) return rawget(o, k) ~= nil or json.variant(o, k) ~= nil end
-- Whether a body is another API's request rather than a chat completions one: an object without messages (embeddings,
-- completions, Responses, Gemini), or with a member only another API's request has at the top level (system: Anthropic
-- Messages and Bedrock Converse; anthropic_version: Anthropic on Bedrock or Vertex AI), in any letter case. A Lua step
-- can't see the request's path, so the body tells them apart; they are refused as an endpoint the guard does not read.
local function other_api(b)
    return is_obj(b) and (not has(b, 'messages') or has(b, 'system') or has(b, 'anthropic_version'))
end

local UUID = '^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$'
-- The JSON text of one Prisma AIRS scan request: the entry, the profile and the metadata. Never tr_id. UTF-8 as it is, as
-- JSON.stringify sends it (\u escapes would make non-ASCII text two to three times the bytes).
local function scan_body(entry, p, cfg)
    local meta = json.ordered({ 'app_name', 'app_user', 'ai_model', 'agent_meta' }, {
        app_name = M.APP_PREFIX .. cfg.appName,
        app_user = p.appUser ~= '' and p.appUser or M.DEFAULT_USER,
        ai_model = p.model ~= '' and M.first_chars(p.model, 100) or 'unknown',
    })
    if p.agentId ~= '' then
        local am = json.ordered({ 'agent_id', 'agent_version' }, { agent_id = p.agentId })
        if cfg.agentVersion ~= '' then am.agent_version = cfg.agentVersion end
        meta.agent_meta = am
    end
    local b = json.ordered({ 'transaction_id', 'ai_profile', 'metadata', 'contents', 'session_id' }, {})
    if p.txnId ~= '' then b.transaction_id = p.txnId end
    b.ai_profile = find(cfg.profile, UUID) and json.object({ profile_id = lower(cfg.profile) }) or json.object({ profile_name = cfg.profile })
    b.metadata = meta
    b.contents = json.array({ entry })
    if p.sessionId ~= '' then b.session_id = p.sessionId end
    return json.encode_text(b)
end

local function add_read_note(p, note)
    p.note = p.note ~= '' and (p.note .. '; ' .. note) or note
    p.readNote = p.readNote ~= '' and (p.readNote .. '; ' .. note) or note
end
-- At most max bytes of s, its first or its newest, in whole characters.
local function cut_bytes(s, max, newest)
    if #s <= max then return s end
    local k = newest and #s - max + 1 or max + 1                        -- the first byte that stays, or the first that goes
    local c = byte(s, k)
    while c and c >= 128 and c < 192 do k = newest and k + 1 or k - 1; c = byte(s, k) end
    return newest and sub(s, k) or sub(s, 1, k - 1)
end
-- One scan: the size limit counts the whole text this leg scans, as it was sent (assemble); the reply's prompt context is
-- cut to the same number.
local function finish(p, cfg, prompt, response, fixed)
    local max, req = cfg.maxScanChars, p.leg == 'request'
    local scanned = req and prompt or response
    if scanned.over then
        if cfg.truncFailClosed then
            return gap(p, cfg, 'This ' .. (req and 'request is' or 'response is') .. ' larger than Prisma AIRS is set to inspect, so it was ' ..
                       (req and 'not forwarded.' or 'withheld.'))
        end
        -- A prompt keeps its newest part, a reply its first, and the escapes in that part are read; the rest passes unscanned,
        -- and nothing is masked. n: the characters kept of the text as it was sent.
        local kept = req and M.sub(scanned.text, -max) or M.sub(scanned.text, 1, max)
        local more, n = reread(kept), M.chars(kept)
        if more then
            local both = kept .. '\n' .. more
            kept = cut_bytes(both, M.MAX_FIELD_BYTES, req)
            n = req and math.max(0, n - M.chars(both) + M.chars(kept)) or math.min(n, M.chars(kept))
        end
        scanned.text, scanned.map = kept, {}
        p.readGap = 'cut'
        p.note = 'scanned ' .. (req and 'the newest ' or 'the first ') .. n .. ' characters'
        p.readNote = p.note
    end
    if not req and M.chars(prompt.text) > max then prompt.text = M.sub(prompt.text, -max) end
    if scanned.text == '' then
        if req then return gap(p, cfg, 'Prisma AIRS found nothing it could inspect in this request, so it was not forwarded.') end
        p.route = 'pass'; p.note = 'an empty reply passes'
        return p
    end
    local _, nb = string.gsub(scanned.text, '<binary, %d+ characters>', '')
    if nb > 0 then add_read_note(p, 'left out of the scan: ' .. nb .. ' binary payload' .. (nb == 1 and '' or 's') .. ' (bytes that are not text)') end
    local entry
    if req then entry = json.object({ prompt = scanned.text })
    elseif prompt.text ~= '' then entry = json.ordered({ 'prompt', 'response' }, { prompt = prompt.text, response = scanned.text })
    else entry = json.object({ response = scanned.text }) end
    if req then p.promptContext = scanned.text end
    p.scanBody = scan_body(entry, p, cfg)
    p.chars = M.chars(scanned.text)
    p.segments = { map = scanned.map, length = p.chars, cut = (#scanned.map == 0) or p.noRaw, fixed = fixed and true or false }
    p.route = 'scan'
    return p
end

-- Whether w holds "stream", spaces, ':', spaces, true: the pattern '"stream"%s*:%s*true' as a loop (on gopher-lua a
-- long run of spaces in that pattern would recurse once per space).
local function says_stream(w)
    local i = 1
    while true do
        local _, b = find(w, '"stream"', i, true)
        if not b then return false end
        local c = run_end(w, b + 1, '%S') + 1
        if byte(w, c) == 58 then
            local d = run_end(w, c + 1, '%S') + 1
            if sub(w, d, d + 3) == 'true' then return true end
        end
        i = b + 1
    end
end

-- The request leg's plan. raw: the body as text, or passed as a table, or nil; h: name -> header value.
function M.read_request(raw, h, cfg)
    local p = new_plan('request', cfg)
    if raw ~= nil and type(raw) ~= 'string' and type(raw) ~= 'table' then
        p.reqEmpty = false
        if not cfg.ok then return refuse_config(p, cfg) end
        return gap(p, cfg, 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.')
    end
    local text = type(raw) == 'string' and raw or ''
    p.raw = text
    p.reqEmpty = type(raw) ~= 'table' and text == ''
    p.declared = (tonumber(header(h, 'Content-Length')) or 0) > 0 or header(h, 'Transfer-Encoding') ~= ''
    local oversize = #text > M.MAX_BODY
    local body, berr, spans, tree
    if not p.reqEmpty and not oversize then body, berr, spans, p.noRaw, tree = body_value(raw) end
    local view = body
    if body == nil and berr then view = refusal_view(raw, berr, tree) end
    -- Ids, never cut.
    p.sessionId = first_id({ header(h, 'x-session-id'), header(h, 'x-claude-code-session-id') })
    p.txnId = first_id({ header(h, 'x-correlation-id'), header(h, 'x-request-id') })
    local user = header(h, 'x-user-id')
    p.appUser = (user ~= '' and M.chars(user) <= 100) and user or M.DEFAULT_USER
    local agent = cfg.agentId
    if agent == '' then agent = header(h, 'X-Agent-ID') end
    if agent == '' then agent = header(h, 'x-claude-code-agent-id') end
    p.agentId = M.chars(agent) <= 100 and agent or ''
    if type(member(view, 'model')) == 'string' then p.bodyModel = member(view, 'model') end
    p.model = p.bodyModel
    -- The stream kind: how the client asked for its reply, so a refusal comes back the same way.
    if member(view, 'stream') == true then p.stream = 'body' end
    -- A model or stream member only in another letter case makes the body one the reader can't read (said when it is
    -- read).
    local case_name
    if is_obj(body) then
        if rawget(body, 'model') == nil then case_name = json.variant(body, 'model') end
        if rawget(body, 'stream') == nil then case_name = case_name or json.variant(body, 'stream') end
    end
    -- A body too large to decode: "stream": true in its first or last 64 KB.
    if oversize and says_stream(sub(text, 1, 65536) .. sub(text, -65536)) then p.stream = 'body' end
    -- The format, before any refusal, so every refusal comes in its shape.
    if other_api(view) then p.format = 'unknown' end
    if not cfg.ok then return refuse_config(p, cfg) end
    if oversize then return gap(p, cfg, 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.') end
    if header(h, 'Upgrade') ~= '' then
        return gap(p, cfg, 'Prisma AIRS does not inspect upgraded connections (a WebSocket), so this one was not opened.')
    end
    if p.reqEmpty then
        -- Headers that say a body was sent, with none to read, are not a request with no body.
        if p.declared then return gap(p, cfg, 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.') end
        p.route = 'pass'; p.note = 'a request with no body passes'
        return p
    end
    if p.format == 'unknown' then
        return refuse_always(p, 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.')
    end
    local enc = lower(header(h, 'Content-Encoding'))
    if enc ~= '' and enc ~= 'identity' then
        return gap(p, cfg, 'Prisma AIRS could not inspect this request (its body is compressed), so it was not forwarded.')
    end
    if body == nil then
        return gap(p, cfg, 'Prisma AIRS could not inspect this request (' .. (READ_ERR[berr] or 'its body is not JSON') .. '), so it was not forwarded.')
    end
    if proto_member(body) then
        return gap(p, cfg, 'Prisma AIRS could not inspect this request (it has a member named __proto__), so it was not forwarded.')
    end
    -- A streamed reply reaches Lua's answer step in one piece, after the model has sent all of it, and can't be
    -- inspected there, so a request that asks for one is refused here, before the scan and the model. onScanError=allow
    -- scans the prompt; the stream then passes unscanned.
    if p.stream == 'body' and cfg.onScanError ~= 'allow' then
        return gap(p, cfg, "Prisma AIRS can't inspect a streamed response on this gateway, so this request (it asks for one) was not forwarded.")
    end
    p.body, p.spans = body, spans
    local refs, segs, unreadable = { allow = cfg.allowDocRefs, assistant = wanted({ role = 'assistant' }, cfg.scanRoles) }, nil, nil
    if case_name then unreadable = case_reason(case_name) else segs, unreadable = read_with(chat_request, body, refs) end
    -- A part the model reads that Prisma AIRS can't (refs.why) refuses the leg whatever onScanError or failOpen say, before
    -- any other reason the reader met past it. Monitor mode, which never blocks, scans the rest, the part as its JSON, and
    -- logs the part as the refusal enforce mode gives it.
    local held = refs.why and ('Prisma AIRS could not inspect this request (' .. refs.why .. '), so it was not forwarded.')
    if held and (cfg.mode ~= 'monitor' or unreadable) then return refuse_always(p, held) end
    if unreadable then return gap(p, cfg, 'Prisma AIRS could not inspect this request (' .. unreadable .. '), so it was not forwarded.') end
    finish(p, cfg, assemble(segs, false, cfg.scanRoles, cfg.maxScanChars, true), { text = '', map = {} }, false)
    if held then
        if p.route ~= 'scan' then return refuse_always(p, held) end
        add_read_note(p, 'monitor mode, gap not enforced: ' .. held)
        p.readGap = 'monitor'
    end
    return p
end

-- The reply leg's plan, from the request leg's carry and the reply.
function M.read_reply(raw, status, h, carry, cfg)
    local p = new_plan('response', cfg)
    p.noRaw = type(raw) == 'table'
    if type(carry) ~= 'table' then
        -- The request leg's record is missing: nothing says what was asked, so the reply can't be judged.
        p.route = 'refuse'
        p.refuse = { kind = 'failure', message = M.messages('response').failure }
        p.note = 'the request leg left no record'
        return p
    end
    local function s(v) return type(v) == 'string' and v or '' end
    p.format = carry.format == 'unknown' and 'unknown' or M.FORMAT
    p.stream = s(carry.stream) ~= '' and carry.stream or 'none'
    p.model, p.bodyModel = s(carry.model), s(carry.bodyModel)
    p.promptContext, p.promptVerdict = s(carry.promptContext), s(carry.promptVerdict)
    p.txnId, p.sessionId, p.agentId = s(carry.txnId), s(carry.sessionId), s(carry.agentId)
    p.appUser = s(carry.appUser) ~= '' and carry.appUser or M.DEFAULT_USER
    if carry.answered == true then
        p.answered = true; p.route = 'pass'; p.note = 'the request leg answered'
        return p
    end
    local st = tonumber(status)
    if st and (st < 100 or st > 599 or st ~= floor(st)) then st = nil end
    p.status = st
    local ok = st == nil or (st >= 200 and st < 300)                  -- a status that can't be read is scanned
    local ctype = lower(header(h, 'Content-Type'))
    p.streamSeen = find(ctype, 'text/event-stream', 1, true) ~= nil or find(ctype, 'application/vnd.amazon.eventstream', 1, true) ~= nil
    if not cfg.ok then return refuse_config(p, cfg) end
    -- The reply to another API's request is refused as the request was, whatever its status: in enforce mode the request
    -- leg refused it already, so this is a monitor-mode request record.
    if p.format == 'unknown' then
        return refuse_always(p, 'Prisma AIRS could not inspect this response (an endpoint it does not read), so it was withheld.')
    end
    -- An LLM reply outside 2xx passes unscanned: no provider puts model text into an error reply.
    if not ok then p.route = 'pass'; p.note = 'a non-2xx reply is not scanned'; return p end
    if p.streamSeen then return gap(p, cfg, 'Prisma AIRS could not inspect this response (an event stream), so it was withheld.') end
    if raw ~= nil and type(raw) ~= 'string' and type(raw) ~= 'table' then
        return gap(p, cfg, 'Prisma AIRS could not inspect this response, so it was withheld.')
    end
    local text = type(raw) == 'string' and raw or ''
    p.raw = text
    if type(raw) ~= 'table' and text == '' then
        local no_body = header(h, 'Content-Length') == '0' and header(h, 'Transfer-Encoding') == ''
        if st == 204 or st == 202 or no_body then p.route = 'pass'; p.note = 'a reply with no body passes'; return p end
        return gap(p, cfg, 'Prisma AIRS could not inspect this response, so it was withheld.')
    end
    if #text > M.MAX_BODY then return gap(p, cfg, 'This response is too large for Prisma AIRS to inspect, so it was withheld.') end
    local enc = lower(header(h, 'Content-Encoding'))
    if enc ~= '' and enc ~= 'identity' then
        return gap(p, cfg, 'Prisma AIRS could not inspect this response (its body is compressed), so it was withheld.')
    end
    local body, berr, spans, noraw = body_value(raw)
    p.noRaw = noraw
    if body == nil then
        return gap(p, cfg, 'Prisma AIRS could not inspect this response (' .. (READ_ERR[berr] or 'its body is not JSON') .. '), so it was withheld.')
    end
    if proto_member(body) then
        return gap(p, cfg, 'Prisma AIRS could not inspect this response (it has a member named __proto__), so it was withheld.')
    end
    p.body, p.spans = body, spans
    local segs, unreadable, fixed = read_with(chat_reply, body)
    if unreadable then return gap(p, cfg, 'Prisma AIRS could not inspect this response (' .. unreadable .. '), so it was withheld.') end
    -- The prompt, as it was forwarded (masked, if it was), goes with the reply as context.
    return finish(p, cfg, { text = p.promptContext, map = {} }, assemble(segs, true, cfg.scanRoles, cfg.maxScanChars, false), fixed)
end

-------------------------------------------------------------------------------------------------------------------
-- The verdict. Only HTTP 200 with a JSON object whose action is exactly allow or block is a verdict; an allow that
-- reports a detector error or a time-out is a failure; 400 or 413 is content Prisma AIRS refused, except a 400 about the
-- profile, which is a configuration problem; 401 or 403 is a rejected key, a
-- configuration problem whatever failOpen says. Anything else, no answer included, is a scanner failure.
-------------------------------------------------------------------------------------------------------------------
local function about_profile(text)
    if type(text) == 'table' then
        local ok, s = pcall(json.encode, text)
        text = ok and s or ''
    end
    return type(text) == 'string' and find(lower(text), 'profile', 1, true) ~= nil
end

function M.judge(status, text)
    local st = tonumber(status)
    if st and st ~= floor(st) then st = nil end
    local body
    if st == 200 then
        if type(text) == 'string' then
            body = json.decode(text)
        elseif type(text) == 'table' then
            local ok, v = pcall(from_table, text, 0)
            body = ok and v or nil
        end
    end
    local outcome, note, message
    if st == nil then
        outcome, note = 'failure', 'no answer from Prisma AIRS'
    elseif st == 400 and about_profile(text) then
        outcome, note, message = 'config', 'Prisma AIRS could not find the profile (HTTP 400)', M.config_message('currentProfile')
    elseif st == 400 or st == 413 then
        outcome, note = 'refused', 'Prisma AIRS refused the content (HTTP ' .. st .. ')'
    elseif st == 401 or st == 403 then
        outcome, note = 'config', 'Prisma AIRS rejected the key (HTTP ' .. st .. ')'
    elseif st ~= 200 then
        outcome, note = 'failure', 'Prisma AIRS answered HTTP ' .. st
    elseif not is_obj(body) then
        outcome, note = 'failure', 'an answer that is not a JSON object'
    elseif rawget(body, 'action') ~= 'allow' and rawget(body, 'action') ~= 'block' then
        outcome, note = 'failure', 'an answer with no action'
    elseif body.action == 'allow' and (rawget(body, 'error') == true or rawget(body, 'timeout') == true or
                                       rawget(body, 'category') == 'error' or rawget(body, 'category') == 'timeout') then
        outcome, note = 'failure', 'an allow that reports an error or a time-out'
    else
        outcome, note = body.action, ''
    end
    return { status = st, body = body, outcome = outcome, note = note, message = message }
end

-- The decision on one judged answer, as this leg takes it: its detections, masking, the reply leg's prompt-only rule,
-- then failOpen and onScanError.
local function flags(obj, prefix, dets)
    if not is_obj(obj) then return end
    for _, k in ipairs(object_keys(obj)) do if rawget(obj, k) == true then dets[#dets + 1] = prefix .. k end end
end
local function decide_one(p, j, cfg)
    local leg, body, dets = p.leg, j.body, {}
    local outcome, note, masked, is_tool = j.outcome, j.note or '', nil, false
    local d = { status = j.status, body = body, category = '', scanId = '', maskedText = nil, via = '', message = j.message }
    if is_obj(body) then
        -- This leg's side first, then the other side, then tool events.
        local mine = leg == 'request' and 'prompt' or 'response'
        local other = mine == 'prompt' and 'response' or 'prompt'
        flags(rawget(body, mine .. '_detected'), mine .. '.', dets)
        flags(rawget(body, other .. '_detected'), other .. '.', dets)
        local td, entries = rawget(body, 'tool_detected'), 0
        if is_obj(td) and (truthy(rawget(td, 'input_detected')) or truthy(rawget(td, 'output_detected'))) then
            is_tool = true
            for _, side in ipairs({ { 'input_detected', 'tool_input.' }, { 'output_detected', 'tool_output.' } }) do
                local sd = rawget(td, side[1])
                local e = is_obj(sd) and rawget(sd, 'detection_entries') or nil
                if is_arr(e) then
                    for i = 1, #e do
                        entries = entries + 1
                        flags(is_obj(e[i]) and rawget(e[i], 'detections') or nil, side[2], dets)
                    end
                end
            end
        end
        if is_obj(td) and entries == 0 and is_obj(rawget(td, 'summary')) then flags(rawget(td.summary, 'detections'), 'tool.', dets) end
        local md = rawget(body, leg == 'request' and 'prompt_masked_data' or 'response_masked_data')
        if is_obj(md) and type(rawget(md, 'data')) == 'string' then masked = md.data end
        if is_tool then
            local te = rawget(td, leg == 'request' and 'input_detected' or 'output_detected')
            local list = is_obj(te) and rawget(te, 'detection_entries') or nil
            local ent = is_arr(list) and list[1] or nil
            local emd = is_obj(ent) and rawget(ent, 'masked_data') or nil
            if is_obj(emd) and type(rawget(emd, 'data')) == 'string' then masked = emd.data end
        end
        d.category = type(rawget(body, 'category')) == 'string' and body.category or ''
        d.scanId = type(rawget(body, 'scan_id')) == 'string' and body.scan_id or ''
    end
    -- Masking. A request body is never a stream, so a prompt can always be masked; a reply that arrived as a stream never is.
    local only_dlp = #dets > 0
    for _, x in ipairs(dets) do if not find(x, '%.dlp$') then only_dlp = false end end
    if masked ~= nil and outcome == 'block' and cfg.applyMask and only_dlp and not p.streamSeen then
        outcome = 'mask'
    elseif masked ~= nil and outcome == 'allow' then
        if p.streamSeen then outcome = 'block'; note = 'Prisma AIRS asked to mask text that is never rewritten' else outcome = 'mask' end
    end
    if outcome == 'mask' then
        local sg = p.segments or { cut = true }
        if sg.cut or sg.fixed or M.chars(masked) ~= sg.length then
            outcome = 'block'; note = 'the masked text could not be written back exactly'
        else
            d.maskedText = masked
        end
    end
    -- The reply leg judges the reply: a block whose detections are all the prompt's (sent as context) lets it through,
    -- when the request leg allowed or masked that prompt.
    if outcome == 'block' and leg == 'response' and #dets > 0 then
        local prompt_only = true
        for _, x in ipairs(dets) do if sub(x, 1, 7) ~= 'prompt.' then prompt_only = false end end
        if prompt_only and (p.promptVerdict == 'allow' or p.promptVerdict == 'mask') then
            outcome = 'allow'; note = 'only the prompt context was flagged; the reply itself was clean'; d.via = 'prompt-only'
        end
    end
    if outcome == 'failure' and cfg.failOpen then outcome = 'allow'; note = 'failed open: ' .. note; d.via = 'failOpen' end
    if outcome == 'refused' and cfg.onScanError == 'allow' then outcome = 'allow'; note = 'gap allowed: ' .. note; d.via = 'onScanError' end
    d.outcome, d.note, d.dets = outcome, note, dets
    d.passes = outcome == 'allow' or outcome == 'mask'
    return d
end

-- ---- masking: exact write-back or nothing ---------------------------------------------------------------------------
-- The masked copy has the scanned text's length in characters, with every "\n" separator in place; each segment gets its
-- own stretch, written over the bytes of the string token it came from. Text that is never rewritten must come back
-- untouched, and what reading a text's escapes added must be masked only where that text is. Every byte outside those tokens
-- stays as the client or the model sent it, and so does a text with nothing masked in it.
local function write_back(p, masked)
    local sg = p.segments or { map = {} }
    if type(masked) ~= 'string' or not sg.map or #sg.map == 0 or sg.cut or sg.fixed or p.noRaw or not p.spans then return nil end
    -- Where each character starts: every byte outside \128-\191 ('()[^\128-\191]', without a gmatch that collects a match
    -- per byte on gopher-lua).
    local starts, pos, n = {}, 1, #masked
    while pos <= n do
        local a = find(masked, '[\128-\255]', pos) or n + 1
        for k = pos, a - 1 do starts[#starts + 1] = k end
        if a > n then break end
        if byte(masked, a) >= 0xC0 then starts[#starts + 1] = a end
        pos = run_end(masked, a + 1, '[^\128-\191]') + 1
    end
    if #starts ~= sg.length then return nil end
    starts[#starts + 1] = #masked + 1
    local function chars_at(i, len) return sub(masked, starts[i + 1], starts[i + len + 1] - 1) end
    local cuts = {}
    for i, m in ipairs(sg.map) do
        if i < #sg.map and chars_at(m.start + m.len, 1) ~= '\n' then return nil end
        local stretch = chars_at(m.start, m.len)
        local src = m.from and sg.map[m.from]
        if not m.maskable then
            if stretch ~= m.orig then
                local again = src and src.maskable and reread(rawget(src.holder, src.key), false, chars_at(src.start, src.len)) or nil
                if not again or not same(stretch, m.orig, again) then return nil end
            end
        else
            local span = json.span(p.spans, m.holder, m.key)
            if not span then return nil end
            if stretch ~= rawget(m.holder, m.key) then cuts[#cuts + 1] = { first = span[1], last = span[2], text = stretch } end
        end
    end
    sort(cuts, function(a, b) return a.first < b.first end)
    local out, pos = {}, 1
    for _, c in ipairs(cuts) do
        if c.first < pos then return nil end
        out[#out + 1] = sub(p.raw, pos, c.first - 1)
        out[#out + 1] = encode_string(c.text, false)
        pos = c.last + 1
    end
    out[#out + 1] = sub(p.raw, pos)
    return concat(out)
end
M.write_back = write_back

-- ---- the refusal: HTTP 200 in the client's own format, so its SDK reads it as a normal reply (blockStatus can force a
-- status for a client that doesn't stream); a streaming client gets the refusal as its own stream; another API's request
-- gets HTTP 403, an OpenAI-style error, as an endpoint the guard does not read. ----------------------------------
local function refusal(p, d, cfg)
    local kind = d.kind ~= '' and d.kind or 'failure'
    local message = d.message ~= '' and d.message or M.messages(p.leg).failure
    local headers = { ['x-airs-blocked'] = 'true', ['x-airs-kind'] = kind }
    if d.category ~= '' then headers['x-airs-category'] = d.category end
    if d.scanId ~= '' then headers['x-airs-scan-id'] = d.scanId end
    local model = p.bodyModel ~= '' and M.first_chars(p.bodyModel, 100) or 'prisma-airs'
    local now = os.time()
    local streaming = p.format ~= 'unknown' and (p.stream == 'body' or (p.leg == 'response' and p.streamSeen))
    local status, ctype, body
    local error_status = not streaming and cfg.blockMode ~= 'native' and tonumber(cfg.blockMode) >= 400
    if p.format == 'unknown' or error_status then
        -- An endpoint the reader doesn't know: HTTP 403, an OpenAI-style error, whatever blockStatus or the body says.
        -- With blockStatus at 400 or above, the refusal is the same error at that status, which SDKs show as an error.
        body = json.encode(json.ordered({ 'error' }, { error = json.ordered({ 'message', 'type', 'param', 'code' },
            { message = message, type = 'prisma_airs_' .. kind, param = NULL, code = 'prisma_airs_' .. kind }) }))
        status, ctype = p.format == 'unknown' and 403 or tonumber(cfg.blockMode), 'application/json'
    elseif streaming then
        local function chunk(delta, finish)
            return json.encode(json.ordered({ 'id', 'object', 'created', 'model', 'choices' }, {
                id = 'chatcmpl-prisma-airs', object = 'chat.completion.chunk', created = now, model = model,
                choices = json.array({ json.ordered({ 'index', 'delta', 'finish_reason' }, { index = 0, delta = delta, finish_reason = finish }) }) }))
        end
        body = 'data: ' .. chunk(json.ordered({ 'role', 'content' }, { role = 'assistant', content = message }), NULL) .. '\n\n' ..
               'data: ' .. chunk(json.object(), 'stop') .. '\n\n' .. 'data: [DONE]\n\n'
        status, ctype = 200, 'text/event-stream'
    else
        body = json.encode(json.ordered({ 'id', 'object', 'created', 'model', 'choices', 'usage' }, {
            id = 'chatcmpl-prisma-airs', object = 'chat.completion', created = now, model = model,
            choices = json.array({ json.ordered({ 'index', 'message', 'finish_reason' }, {
                index = 0, message = json.ordered({ 'role', 'content' }, { role = 'assistant', content = message }), finish_reason = 'stop' }) }),
            usage = json.ordered({ 'prompt_tokens', 'completion_tokens', 'total_tokens' }, { prompt_tokens = 0, completion_tokens = 0, total_tokens = 0 }) }))
        status = cfg.blockMode ~= 'native' and tonumber(cfg.blockMode) or 200
        ctype = 'application/json'
    end
    headers['Content-Type'] = ctype
    return { status = status, headers = headers, body = body, contentType = ctype, streaming = streaming, kind = kind, message = message }
end

M.DESCRIPTIONS = { url_cats = 'Malicious or inappropriate URLs detected', dlp = 'Sensitive data (PII, credentials, secrets) detected',
                   injection = 'Prompt injection or jailbreak attempt detected', toxic_content = 'Toxic, hateful, or inappropriate content detected',
                   malicious_code = 'Malicious code or command injection detected', agent = 'AI agent manipulation attempt detected',
                   topic_violation = 'Content violates topic policies', db_security = 'Database security violation detected',
                   ungrounded = 'Ungrounded or hallucinated content detected' }
-- Monitor mode names a decision for what it would have been; each name's refusal kind.
local MONITORED = { monitored_block = 'block', mask_not_applied = 'block', failed_open = 'failure', gap_unenforced = 'refused', config_unenforced = 'config' }

-- The leg's decision, from its plan and the judged answer of its scan (nil when the scan did not run). action: pass
-- (forward as received), mask (forward d.body), refuse (send d.refusal). On the request leg, d.carry is what the reply
-- leg needs.
function M.decide(p, j, cfg)
    local monitor, req = cfg.mode == 'monitor', p.leg == 'request'
    local d = { leg = p.leg, mode = cfg.mode, format = p.format, route = p.route,
                stream = (p.leg == 'response' and p.streamSeen) and 'event-stream-reply' or p.stream,
                action = 'pass', outcome = '', kind = '', message = '', detections = '', category = '', scanId = '', airsStatus = '',
                scans = '', chars = '', masked = false, body = nil, note = p.note or '', refusal = nil, carry = nil, promptVerdict = '' }
    if p.answered then return d end
    local kind, message, masked_text = '', '', nil
    if p.route == 'refuse' then
        kind, message = p.refuse.kind, p.refuse.message
        d.outcome = kind
    elseif p.route == 'scan' then
        local skipped = j == nil
        local dd = decide_one(p, skipped and { status = nil, outcome = 'failure', note = 'a scan step did not run' } or j, cfg)
        local outcome, note = dd.outcome, dd.note
        d.airsStatus = dd.status and tostring(dd.status) or 'none'
        d.scans = skipped and '0' or '1'
        d.chars = skipped and '0' or tostring(p.chars)
        if is_obj(dd.body) then d.category = dd.category; d.scanId = dd.scanId end
        d.detections = concat(dd.dets, ',')
        if req then d.promptVerdict = find(note, '^failed open') and 'failed-open' or outcome end
        if monitor and outcome ~= 'allow' then
            local act = is_obj(dd.body) and rawget(dd.body, 'action') or ''
            if outcome == 'mask' then outcome = act == 'block' and 'monitored_block' or 'mask_not_applied'
            elseif outcome == 'block' then outcome = (act == 'allow' and not p.streamSeen) and 'mask_not_applied' or 'monitored_block'
            elseif outcome == 'failure' then outcome = 'failed_open'
            elseif outcome == 'refused' then outcome = 'gap_unenforced'
            elseif outcome == 'config' then outcome = 'config_unenforced' end
        end
        -- Monitor mode scanned a leg enforce mode refuses (a document by reference): an allow is logged as that refusal.
        if monitor and outcome == 'allow' and p.readGap == 'monitor' then outcome = 'gap_unenforced' end
        if note ~= '' then d.note = p.readNote ~= '' and (p.readNote .. '; ' .. note) or note end
        if outcome == 'mask' then
            local out = write_back(p, dd.maskedText)
            if not out then
                outcome = 'block'; d.note = 'the masked text could not be written back exactly'
            else
                d.action, d.body, d.masked, masked_text = 'mask', out, true, dd.maskedText
            end
        end
        d.outcome = outcome
        if outcome ~= 'allow' and outcome ~= 'mask' then
            kind = MONITORED[outcome] or ((outcome == 'block' or outcome == 'refused' or outcome == 'config') and outcome or 'failure')
            if kind == 'config' and dd.message then message = dd.message end
        end
    end
    if kind ~= '' then
        local mm = M.messages(p.leg)
        if message == '' then
            message = kind == 'block' and mm.block or (kind == 'refused' and mm.refused or (kind == 'config' and mm.key or mm.failure))
        end
        if kind == 'block' then
            -- Name what was found, then the scan id.
            local seen, names = {}, {}
            for _, det in ipairs(split_commas(d.detections)) do
                local key = (string.gsub(det, '^[a-z_]+%.', ''))
                if M.DESCRIPTIONS[key] and not seen[key] then seen[key] = true; names[#names + 1] = M.DESCRIPTIONS[key] end
            end
            if #names > 0 then message = message .. ' ' .. concat(names, '; ') .. '.' end
        end
        if d.scanId ~= '' then message = message .. ' Scan ID: ' .. d.scanId .. '.' end
        d.kind, d.message = kind, message
        if monitor then
            -- Monitor mode: nothing the client gets changes; the decision is logged as what it would have been.
            if not MONITORED[d.outcome] then
                d.outcome = ({ block = 'monitored_block', failure = 'failed_open', refused = 'gap_unenforced', config = 'config_unenforced' })[kind] or 'failed_open'
            end
            d.action, d.route = 'pass', 'pass'
            d.note = (d.note ~= '' and (d.note .. '; ') or '') ..
                     (d.outcome == 'mask_not_applied' and 'monitor mode: a masked copy was not applied' or ('monitor mode, not enforced: ' .. message))
        else
            d.action = 'refuse'
            d.refusal = refusal(p, d, cfg)
        end
    end
    if req then
        d.carry = { v = 1, format = p.format, stream = p.stream, model = p.model, bodyModel = p.bodyModel, reqEmpty = p.reqEmpty, declared = p.declared,
                    promptContext = masked_text or p.promptContext, promptVerdict = d.promptVerdict, txnId = p.txnId, sessionId = p.sessionId,
                    appUser = p.appUser, agentId = p.agentId, answered = d.action == 'refuse' }
    end
    return d
end

-- The log line: one per leg; never the scanned text, a credential, the profile, the session id, or any header value but
-- the transaction id. A body passed as a table is named first in the note: what it changes is not seen
-- anywhere else.
M.PARSED_NOTE = "its body came parsed, with no raw text: duplicate keys can't be seen, and a mask becomes a block"
function M.log_line(p, d, ms)
    local note = d.note ~= '' and d.note or ((p.route == 'refuse' and p.refuse) and p.refuse.message or '')
    if p.noRaw then note = M.PARSED_NOTE .. (note ~= '' and ('; ' .. note) or '') end
    return json.encode(json.ordered({ 'v', 'leg', 'mode', 'format', 'route', 'stream', 'outcome', 'kind', 'detections', 'scan_id', 'airs_status',
                                      'transaction_id', 'chars', 'scans', 'masked', 'ms', 'note' }, {
        v = M.VERSION, leg = p.leg, mode = d.mode or p.mode or 'enforce', format = p.format, route = d.route, stream = d.stream, outcome = d.outcome,
        kind = d.kind, detections = d.detections, scan_id = d.scanId, airs_status = d.airsStatus, transaction_id = p.txnId, chars = d.chars,
        scans = d.scans, masked = d.masked, ms = ms or NULL, note = note }))
end

-- The answer when a step itself fails (an error the step's guard catches): HTTP 503, plain JSON, kind failure.
M.BACKSTOP = {
    status = 503, contentType = 'application/json',
    body = '{"error":{"message":"Prisma AIRS could not complete its check, so this was not passed on.","type":"prisma_airs_unavailable","code":"prisma_airs_unavailable"}}',
    headers = { ['x-airs-blocked'] = 'true', ['x-airs-kind'] = 'failure', ['Content-Type'] = 'application/json' },
}

-- KrakenD joins the files in sources into one chunk, so a source never ends in a return (it would end the chunk's
-- syntax there); the global is the only hand-over.
prisma_airs_core = M
