-- Prisma AIRS for the IBM DataPower Nano Gateway: the core, in Lua 5.1, for Nano's LuaScript policy. It reads the body,
-- builds the scan, judges Prisma AIRS's answer, and writes the refusal and the log line. No globals, no require, no io,
-- os.getenv or load: tools/build.py puts it inside each LuaScript step, and the tests run it under LuaJIT.
local M = {}
M.VERSION = 'panw-airs-nano1'

local byte, char, sub, find, fmt, rep = string.byte, string.char, string.sub, string.find, string.format, string.rep
local floor, concat, sort = math.floor, table.concat, table.sort

-------------------------------------------------------------------------------------------------------------------
-- UTF-8. Lengths, offsets and maxScanChars count characters (code points); Prisma AIRS's own limits and the body cap
-- count bytes.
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

-- The number of characters in s (s is well-formed UTF-8).
function M.chars(s)
    local _, n = string.gsub(s, '[^\128-\191]', '')
    return n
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

-- s with each byte that is not part of well-formed UTF-8 as U+FFFD, the way the writer sends it.
local function well_formed(s)
    if utf8_ok(s, 1, #s) then return s end
    local out, i, n = {}, 1, #s
    while i <= n do
        local a = find(s, '[\128-\255]', i) or n + 1
        if a > i then out[#out + 1] = sub(s, i, a - 1) end
        if a > n then break end
        local cp, len = utf8_at(s, a)
        out[#out + 1] = cp and sub(s, a, a + len - 1) or '\239\191\189'
        i = a + (cp and len or 1)
    end
    return concat(out)
end

-- The longest start of s (or its end, with newest) within max bytes, no character cut in two (s is well-formed UTF-8).
local function cut_bytes(s, max, newest)
    local n = #s
    if n <= max then return s end
    local function inner(k) local c = byte(s, k); return c and c >= 0x80 and c <= 0xBF end     -- not a character's first byte
    if newest then
        local i = n - max + 1
        while inner(i) do i = i + 1 end
        return sub(s, i)
    end
    local j = max
    while j > 0 and inner(j + 1) do j = j - 1 end
    return sub(s, 1, j)
end

-------------------------------------------------------------------------------------------------------------------
-- JSON: the core's own reader and writer, so nothing depends on Nano's json library. Arrays and objects stay apart,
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
-- The values a body may hold ('too many values'): each takes memory of its own, about 300 bytes for an empty object, so
-- 10 MB of empty objects would take 1 GB.
M.MAX_VALUES = 100000

local function jtype(v)
    if type(v) ~= 'table' then return nil end
    local mt = getmetatable(v)
    return mt and mt.__jsontype or nil
end
-- A number above 2^53, which a double may not hold: its digits as they were sent, which the scan must show. It is a kind of
-- value of its own, so no reader takes it for a number, a text, a list or an object.
local LONG_MT = { __jsontype = 'long' }
local function is_long(v) return getmetatable(v) == LONG_MT end
-- An empty table from a body Nano parsed itself (from_table) is 'empty': Lua has no [] or {} of its own, and a table with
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
-- proportion to the body (a full path per string would grow with the square of it). A string at the top level sits under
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
local function fold(k)
    local f = string.lower(k)
    if find(f, '[\196\197\226]') then
        f = (string.gsub(f, '\197\191', 's'):gsub('\226\132\170', 'k'):gsub('\196[\176\177]', 'i'))
    end
    return f
end

-- decode(text [, long]) -> value, nil, spans | nil, err [, tree]. With long, numbers above 2^53 that were written out (16
-- digits or more before any point) come as LONG_MT has them, else as the nearest double. err: 'not JSON', 'duplicate keys', 'invalid UTF-8', 'nested too
-- deeply', 'too complex' (more than MAX_FAR numbers past 1e+-30), 'too many values' (more than MAX_VALUES); with
-- 'duplicate keys' the tree comes too (the later of two members wins, as JavaScript's JSON.parse keeps it), for what a
-- refusal needs to know (the stream kind, the model), never for scanning.
-- json.span(spans, holder, key) = { first, last }: the byte range of each string value's token (its quotes included).
-- An object whose member names are not all their own fold keeps them by fold (its metatable's variants: fold -> name), so
-- a reader looking for a name can tell in one step that the member is there in another letter case (json.variant).
function json.decode(s, long)
    if type(s) ~= 'string' then return nil, 'not JSON' end
    local pos, n = 1, #s
    local spans, dup, values, budget = {}, false, 0, M.MAX_VALUES
    local function throw(e) error({ [JSON_ERR] = e }, 0) end
    local function ws()
        local _, e = find(s, '^[ \t\r\n]*', pos)
        pos = e + 1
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
            local _, e = find(s, '^%d*', p + 1)
            p = e + 1
        else
            throw('not JSON')
        end
        local int_digits, frac, frac_end = p - lead, nil, nil
        if byte(s, p) == 46 then
            local _, e = find(s, '^%d+', p + 1)
            if not e then throw('not JSON') end
            frac, frac_end = p + 1, e
            p = e + 1
        end
        local e10 = 0
        c = byte(s, p)
        if c == 101 or c == 69 then
            p = p + 1
            c = byte(s, p)
            local neg = c == 45
            if c == 43 or c == 45 then p = p + 1 end
            local _, e = find(s, '^%d+', p)
            if not e then throw('not JSON') end
            local d = e - p + 1
            if d == 1 then e10 = byte(s, p) - 48
            elseif d == 2 then local a, b = byte(s, p, e); e10 = a * 10 + b - 528
            elseif d == 3 then local a, b, x = byte(s, p, e); e10 = a * 100 + b * 10 + x - 5328
            else
                local _, z = find(s, '^0*', p)              -- leading zeros
                if e - z > 9 then e10 = 1e9 elseif e > z then e10 = tonumber(sub(s, z + 1, e)) end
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
            if byte(s, frac) == 48 then _, z = find(s, '^0*', frac) end
            if z < frac_end then m = e10 - (z - frac + 2) end
        end
        if m and (m > 30 or m < -30) then
            far = far + 1
            if far > MAX_FAR then throw('too complex') end
        end
        -- LuaJIT reads past a six-digit exponent as nil, where Python and JavaScript read Infinity or 0. A nil would drop
        -- the member or end the array early, hiding what follows from the scan, so the body is not JSON.
        local sent = sub(s, start, p - 1)
        local x = tonumber(sent)
        if x == nil then throw('not JSON') end
        if long and int_digits > 15 and (x > 9007199254740991 or x < -9007199254740991) then
            return setmetatable({ digits = sent }, LONG_MT)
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
            local order, folded = {}, {}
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
local ESC_GAP = {}                                                      -- a control character's escape with a space after it
for c = 0, 31 do ESC[c] = ESC[c] or fmt('\\u%04x', c); ESC_GAP[c] = ESC[c] .. ' ' end

-- Whether what stands at byte i of s would run into the letter of an escape right before it: anything but white space, a quote
-- or another escape, unless that one is a \uXXXX, which is read as its character.
local function joins(s, i)
    local c = byte(s, i)
    if c == 92 then
        local _, e = find(s, '^\\+', i)
        return byte(s, e + 1) == 117
    end
    return c ~= nil and c ~= 34 and c ~= 32 and (c < 9 or c > 13)
end
-- A terminal's code (a colour, say) whose ESC stands right before byte i of s: [, digits, ";", ":" or "?", and a letter; or one
-- of ( ) * + # and a letter or a digit. The byte it ends with, or nil.
local function code_end(s, i)
    local _, e = find(s, '^%[[%d;:?]*%a', i)
    if not e then _, e = find(s, '^[()*+#]%w', i) end
    return e
end
-- A JSON string. form: true, everything past ASCII as \u escapes (the wire form); false, UTF-8 as it is (as JavaScript's
-- JSON.stringify writes it); 'scan', the same with a space after a control character's escape when the next character would run
-- into it, but none in a terminal's code (see legible). Bytes that are not UTF-8 become U+FFFD.
local function encode_string(v, form)
    local ascii, scan = form == true, form == 'scan'
    local out, i, n, k = {}, 1, #v, 0                                   -- k: the pieces in out
    while i <= n do
        local a = find(v, '[%z\1-\31"\\\128-\255]', i)
        if not a then out[k + 1] = sub(v, i); break end
        if a > i then k = k + 1; out[k] = sub(v, i, a - 1) end
        local c = byte(v, a)
        k = k + 1
        if c < 0x80 then
            out[k] = scan and c < 32 and joins(v, a + 1) and not (c == 27 and code_end(v, a + 1)) and ESC_GAP[c] or ESC[c]
            i = a + 1
        else
            local cp, len = utf8_at(v, a)
            if not cp then
                out[k] = ascii and '\\ufffd' or '\239\191\189'
                i = a + 1
            elseif not ascii then
                out[k] = sub(v, a, a + len - 1)
                i = a + len
            elseif cp >= 0x10000 then
                local w = cp - 0x10000
                out[k] = fmt('\\u%04x\\u%04x', 0xD800 + floor(w / 0x400), 0xDC00 + w % 0x400)
                i = a + len
            else
                out[k] = fmt('\\u%04x', cp)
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
-- would take 1.5 ms for one subnormal. At each length k the candidates are x cut to k digits and the next k-digit number up;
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
    local X, n = sub(f40, 1, 1) .. sub(f40, 3, 42), tonumber(sub(f40, 44)) + 1
    local m, e2 = math.frexp(x)
    local u = fmt('%.17e', x < SMALLEST_NORMAL and 2 ^ -1074 or 2 ^ (e2 - 53))   -- the gap to the next double up
    local U, eu = tonumber(sub(u, 1, 19)), tonumber(sub(u, 21))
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
    return strip(sub(t, 1, 1) .. sub(t, 3, 18)), tonumber(sub(t, 20)) + 1
end

-- A number as JavaScript writes it (String(), and JSON.stringify for a finite one): the fewest digits that read back as
-- the same double, plain from 1e-7 up to 1e21, exponent notation outside it.
local function js_number(x)
    if x ~= x then return 'NaN' end
    if x == math.huge then return 'Infinity' end
    if x == -math.huge then return '-Infinity' end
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
    if x ~= x or x == math.huge or x == -math.huge then return 'null' end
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
    if jt == 'long' then return v.digits end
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
-- Prisma AIRS's own limits, in UTF-8 bytes (measured in December 2026): 100 for app_user, app_name and ai_model, and
-- 2,097,152 for each content field (prompt, response). Over one, it answers HTTP 400. The agent fields are held to 100
-- here too.
M.META_BYTES = 100
M.MAX_FIELD_BYTES = 2097152
local SETTING_NAMES = { 'currentProfile', 'enforcementMode', 'failOpen', 'onScanError', 'scanMessageRoles', 'maxScanChars',
                        'truncationFailClosed', 'applyDlpMasking', 'allowDocumentReferences', 'blockStatus', 'appName', 'agentId',
                        'agentVersion', 'prismaAirsEndpoint' }
local KNOWN = {}
for _, k in ipairs(SETTING_NAMES) do KNOWN[k] = true end

function M.config_message(name)
    return 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: ' .. name .. '.'
end

-- s without ASCII whitespace at either end, in linear time: gsub('%s+$') backtracks across every long run of inner
-- whitespace, and would take seconds for a header with 32,768 inner spaces.
local function trim(s)
    local a = find(s, '%S')
    if not a then return '' end
    local b = #s
    local c = byte(s, b)
    while c == 32 or (c >= 9 and c <= 13) do b = b - 1; c = byte(s, b) end
    return sub(s, a, b)
end
M.trim = trim

-- A member's name that says nothing by itself: one plain word (an @ only before it, as in @type) with fewer than nine digits
-- in it, since an id number, a phone or a card number has more.
local function plain_name(k)
    k = tostring(k)
    if #k > 65 or not find(k, '^@?[%w_.:$%-]+$') or (#k > 64 and byte(k) ~= 64) then return false end
    local _, digits = string.gsub(k, '%d', '')
    return digits < 9
end
M.plain_name = plain_name

function M.settings(raw)
    local problems = {}
    if type(raw) ~= 'table' then problems[1] = 'the settings'; raw = {} end
    -- A name that is no setting: the one meant would silently keep its default. One that starts with _ is a comment, and one that
    -- is no plain word is not repeated.
    local unknown = {}
    for k in pairs(raw) do
        if not KNOWN[k] and sub(tostring(k), 1, 1) ~= '_' then unknown[#unknown + 1] = M.plain_name(k) and tostring(k) or 'a name' end
    end
    sort(unknown)
    for _, k in ipairs(unknown) do problems[#problems + 1] = k .. ' (no setting has this name)' end
    -- A value as text: booleans as written, numbers as JavaScript's String() writes them; blank is unset. A list or an
    -- object is a bad value for every setting.
    local function get(name)
        local v = raw[name]
        if v == nil then return nil end
        local s
        if type(v) == 'string' then s = trim(v)
        elseif type(v) == 'number' then s = js_number(v)
        elseif type(v) == 'boolean' then s = v and 'true' or 'false'
        else problems[#problems + 1] = name; return nil end
        if s == '' then return nil end
        return s
    end
    local function bool(name, dflt)
        local v = get(name)
        if v == nil then return dflt end
        local l = v:lower()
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
        local l = v:lower()
        for _, a in ipairs(allowed) do if a == l then return l end end
        problems[#problems + 1] = name
        return dflt
    end
    local c = {}
    -- Monitor mode: every decision is made and logged, and none changes what the client gets.
    c.mode = one_of('enforcementMode', 'enforce', { 'enforce', 'monitor' })
    c.failOpen = bool('failOpen', false)
    c.onScanError = one_of('onScanError', 'block', { 'block', 'allow' })
    -- What gets read: user turns and tool results always; system (and developer) and assistant text only when listed.
    local roles, list = get('scanMessageRoles'), { 'user' }
    if roles ~= nil then
        local function add(r) for _, x in ipairs(list) do if x == r then return end end list[#list + 1] = r end
        for part in (roles:lower() .. ','):gmatch('([^,]*),') do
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
    -- A document given by reference (a file id, a file or document URL) is content the model reads and the scan never
    -- gets: refused unless this is true, when the part is scanned as its JSON and the call goes on. onScanError and
    -- failOpen don't open it; monitor mode scans the rest and logs it.
    c.allowDocRefs = bool('allowDocumentReferences', false)
    -- How refusals are answered: native, or one status forced on every refusal to a client that doesn't stream.
    local bs = get('blockStatus')
    if bs == nil or bs:lower() == 'native' then c.blockMode = 'native'
    elseif find(bs, '^[1-5]%d%d$') then c.blockMode = bs
    else problems[#problems + 1] = 'blockStatus'; c.blockMode = 'native' end
    -- Names in the scan's metadata.
    local app = get('appName') or 'Gateway'
    if #app > 64 or not find(app, '^[A-Za-z0-9._%- ]+$') then problems[#problems + 1] = 'appName'; app = 'Gateway' end
    c.appName = app
    c.agentId = get('agentId') or ''
    c.agentVersion = cut_bytes(get('agentVersion') or '', M.META_BYTES)
    -- The endpoint: one of Prisma AIRS's API hosts (service, service-<two letters> for a region, service-frmod for FedRAMP
    -- Moderate), so the key can't be sent anywhere else.
    local ep = (get('prismaAirsEndpoint') or M.DEFAULT_ENDPOINT):lower()
    if ep ~= M.DEFAULT_ENDPOINT and ep ~= 'service-frmod.api.aisecurity.paloaltonetworks.com' and
       not find(ep, '^service%-[a-z][a-z]%.api%.aisecurity%.paloaltonetworks%.com$') then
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
-- Reading OpenAI-compatible chat completions, the one format these steps read: what each leg scans, the size limit, and
-- the scan body.
-------------------------------------------------------------------------------------------------------------------
M.MAX_BODY = 10485760                          -- bytes: a larger body is refused before it is parsed
M.APP_PREFIX = 'DataPowerNano-'                -- app_name is DataPowerNano-<appName>, the <VENDOR>-<CUSTOMER_APP> form
M.DEFAULT_USER = 'datapower-nano'              -- app_user without a usable x-user-id
M.FORMAT = 'openai-chat'

local is_obj, is_arr = json.is_object, json.is_array
local function lower(s) return string.lower(s) end

function M.messages(leg)
    local req = leg ~= 'response'
    return {
        block = req and 'Request blocked by Prisma AIRS security policy.' or 'Response blocked by Prisma AIRS security policy.',
        refused = req and 'Prisma AIRS could not inspect this request, so it was not forwarded.' or 'Prisma AIRS could not inspect this response, so it was withheld.',
        failure = req and 'Prisma AIRS could not scan this request, so it was not forwarded.' or 'Prisma AIRS could not scan this response, so it was withheld.',
        key = 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.',
    }
end

-- A Lua table tree Nano parsed itself, as this reader's JSON values: a table with keys 1..n only is an array, an empty
-- table is both an empty list and an empty object (EMPTY_MT), any other table an object; a value JSON has no word for is
-- null. Member order is lost (a Lua table has none), so an object's members come in sorted order. Two member names that
-- fold the same are duplicate keys, as the decoder finds them, and the folds are kept as the decoder keeps them. seen.n
-- counts the values, held to MAX_VALUES as the decoder holds them. A table is read by what it holds, never by a metatable
-- that a JSON library set on it.
local function from_table(v, depth, seen)
    seen.n = seen.n + 1
    if seen.n > M.MAX_VALUES then error({ [JSON_ERR] = 'too many values' }, 0) end
    local tv = type(v)
    if tv == 'string' then return well_formed(v) end
    if tv == 'number' or tv == 'boolean' then return v end
    if tv ~= 'table' or v == NULL then return NULL end
    if depth >= MAX_DEPTH then error({ [JSON_ERR] = 'nested too deeply' }, 0) end
    local count, n = 0, 0
    for _ in next, v do count = count + 1 end
    if count == 0 then return setmetatable({}, EMPTY_MT) end
    while rawget(v, n + 1) ~= nil do n = n + 1 end
    if count == n then
        local a = setmetatable({}, ARRAY_MT)
        for i = 1, n do a[i] = from_table(rawget(v, i), depth + 1, seen) end
        return a
    end
    local order, folded = {}, {}
    local mt = { __jsontype = 'object', order = order }
    local o = setmetatable({}, mt)
    local keys = {}
    for k in next, v do keys[#keys + 1] = k end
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
        rawset(o, ks, from_table(rawget(v, k), depth + 1, seen))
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
-- when padding has more base64 after it. One pass, so its time grows with the text and not with the square of a run of
-- padding, and the bytes are joined 2,048 at a time, so a large image doesn't take a table entry per byte.
local B64_SPACE = { [9] = true, [10] = true, [11] = true, [12] = true, [13] = true, [32] = true }
local function b64_bytes(s, max_bytes)
    local out, piece, np, count, buf, bits, padded = {}, {}, 0, 0, 0, 0, false
    for i = 1, #s do
        local c = byte(s, i)
        if c == 61 then                                                 -- '='
            padded = true
        elseif not B64_SPACE[c] then
            local v = B64_INDEX[c]
            if not v or padded then return nil end
            buf = (buf * 64 + v) % 16777216
            bits = bits + 6
            if bits >= 8 then
                bits = bits - 8
                np, count = np + 1, count + 1
                piece[np] = char(floor(buf / 2 ^ bits) % 256)
                if np == 2048 then out[#out + 1] = concat(piece); np = 0 end
                if max_bytes and count >= max_bytes then break end
            end
        end
    end
    if np > 0 then out[#out + 1] = concat(piece, '', 1, np) end
    return concat(out)
end
local SIGNATURES = { '\137PNG', '\255\216\255', 'GIF8', '%PDF', 'PK\3\4', 'RIFF', 'ID3', '\31\139', 'BM', '\0\0\0' }
local function has_signature(b)
    for _, sig in ipairs(SIGNATURES) do if sub(b, 1, #sig) == sig then return true end end
    return false
end
-- Whether a media type is text, judged on its whole subtype: text/*; a +json, +xml, +yaml or +csv suffix; a JSON, XML,
-- YAML, CSV, script or form subtype, with or without x-. Office files (application/vnd.openxmlformats-officedocument...)
-- are zip archives, not text.
local TEXT_SUFFIX = { json = true, xml = true, yaml = true, csv = true }
local TEXT_SUBTYPE = { ['xml-dtd'] = true, ['xml-external-parsed-entity'] = true, svg = true }
for _, w in ipairs({ 'json', 'xml', 'yaml', 'csv', 'jsonl', 'jsonlines', 'ndjson', 'json-seq', 'javascript', 'ecmascript', 'sh', 'python',
                     'www-form-urlencoded', 'sql', 'graphql', 'toml' }) do
    TEXT_SUBTYPE[w], TEXT_SUBTYPE['x-' .. w] = true, true
end
local function is_text_type(mt)
    mt = lower(mt)
    if sub(mt, 1, 5) == 'text/' then return true end
    local subtype = sub(mt, (find(mt, '/', 1, true) or 0) + 1)
    local _, plus = find(subtype, '^.*%+')                              -- the last '+'
    return TEXT_SUBTYPE[subtype] or (plus and TEXT_SUFFIX[sub(subtype, plus + 1)]) or false
end
local function valid(b) return utf8_ok(b, 1, #b) end
-- Text in UTF-16, as some Windows programs save it: bytes that start with its mark, or with a zero in every other place. As
-- UTF-8, or nil for anything else. Asked for only where the type says text, or the bytes would pass for UTF-8: sound can hold
-- a zero in every other place too. And whether half of a pair stands alone in it, as in no real text.
local ASCII = {}
for i = 0, 127 do ASCII[i] = char(i) end
local function utf16_text(b)
    local n = #b - #b % 2
    local b1, b2 = byte(b, 1, 2)
    local le, be = b1 == 0xFF and b2 == 0xFE, b1 == 0xFE and b2 == 0xFF
    local function zeros(first)                                         -- at first, first + 2, ... of the first eight bytes
        if n < 8 then return false end
        for i = first, 8, 2 do
            if byte(b, i) ~= 0 or byte(b, i % 2 == 0 and i - 1 or i + 1) == 0 then return false end
        end
        return true
    end
    local low = le or (not be and zeros(2))                             -- the low byte first
    if not low and not be and not zeros(1) then return nil end
    local out, half, alone = {}, nil, false                             -- half: the first half of a pair
    for i = (le or be) and 3 or 1, n, 1024 do
        local t = { byte(b, i, i + 1023 < n and i + 1023 or n) }
        local piece, np = {}, 0
        for j = 1, #t, 2 do
            local cp = low and t[j] + t[j + 1] * 256 or t[j] * 256 + t[j + 1]
            if half and cp >= 0xDC00 and cp <= 0xDFFF then
                np = np + 1; piece[np] = utf8_char(0x10000 + (half - 0xD800) * 0x400 + (cp - 0xDC00)); half = nil
            else
                if half then np = np + 1; piece[np] = '\239\191\189'; half, alone = nil, true end
                if cp < 128 then np = np + 1; piece[np] = ASCII[cp]
                elseif cp >= 0xD800 and cp <= 0xDBFF then half = cp
                elseif cp >= 0xDC00 and cp <= 0xDFFF then np = np + 1; piece[np] = '\239\191\189'; alone = true
                else np = np + 1; piece[np] = utf8_char(cp) end
            end
        end
        out[#out + 1] = concat(piece, '', 1, np)
    end
    if half then out[#out + 1] = '\239\191\189' end
    return concat(out), alone or half ~= nil
end
local TOKEN = '[%w!#%$&%^_%.%+%-]+'
-- The scheme of a URL as a WHATWG URL parser (node's URL, a browser) reads it, in lowercase, or nil when v is not one: C0
-- control characters and spaces before it are skipped, and tabs and newlines in it are ignored.
local function url_scheme(v)
    if type(v) ~= 'string' then return nil end
    local _, a = find(v, '^[%z\1- ]*')
    local _, b = find(v, '^[%w+.\t\n\r-]*', a + 1)
    if byte(v, b + 1) ~= 58 then return nil end                     -- ':'
    local s = lower((string.gsub(sub(v, a + 1, b), '[\t\n\r]', '')))
    return find(s, '^%a') and s or nil
end
-- A data: URL taken apart as URL parsers do it: all before the first comma is its head, in which tabs and line breaks don't
-- count, and it is base64 when the head ends in ;base64, with or without spaces. Returns the comma's position, the media type,
-- whether it says base64, and whether it is written in the usual form (a type or none, name=value parameters, no space, at most
-- 262 characters); nil when s is no such URL.
local function data_url(s)
    if url_scheme(s) ~= 'data' then return nil end
    local colon = find(s, ':', 1, true)
    local comma = find(s, ',', colon, true)
    if not comma then return nil end
    local pos = colon + 1
    local _, b = find(s, '^' .. TOKEN .. '/' .. TOKEN, pos)
    if b then pos = b + 1 end
    while true do
        local _, d = find(s, '^;' .. TOKEN .. '=[^;,%s]*', pos)
        if not d then break end
        pos = d + 1
    end
    if lower(sub(s, pos, pos + 6)) == ';base64' then pos = pos + 7 end
    local usual = pos == comma and (comma <= 262 or comma <= 4 * 262 and M.chars(sub(s, 1, comma)) <= 262)
    local head = trim((string.gsub(sub(s, colon + 1, comma - 1), '[\t\n\r]', '')))
    local is64 = lower(sub(head, -6)) == 'base64' and sub(trim(sub(head, 1, -7)), -1) == ';'
    local kind = trim(string.match(head, '^[^;]*'))
    return comma, kind ~= '' and kind or 'text/plain', is64, usual
end
local function latin1(b) return (string.gsub(b, '[\128-\255]', function(c) return utf8_char(byte(c)) end)) end
-- %XX read as the characters they stand for, in Latin-1 when a run of them is not UTF-8; any other % stays.
local function percent(s)
    local i, from, out = find(s, '%%%x%x'), 1, {}
    if not i then return s end
    while i do
        local run, j = {}, i
        while find(s, '^%%%x%x', j) do run[#run + 1] = char(tonumber(sub(s, j + 1, j + 2), 16)); j = j + 3 end
        run = concat(run)
        out[#out + 1] = sub(s, from, i - 1)
        out[#out + 1] = valid(run) and run or latin1(run)
        from = j
        i = find(s, '%%%x%x', j)
    end
    out[#out + 1] = sub(s, from)
    return concat(out)
end
-- b without the zeros that stand after every character of a stretch of four or more (UTF-16 or UTF-32 read as bytes), each
-- stretch on a line of its own, and once more with the character after it, which is its last one when the zero comes first. Other
-- zeros part two texts, and stay. A character is one byte when b is not UTF-8.
local function no_zeros(b)
    local at = find(b, '%z')
    if not at then return b end
    local one = valid(b) and '[^%z\128-\191][\128-\191]*' or '[^%z]'
    local unit, last = '^' .. one .. '%z%z?%z?', '^' .. one .. '$'
    local out, from = {}, 1
    while at do
        if byte(b, at + 1) == 0 and (at == 1 or byte(b, at - 1) == 0) then at = (find(b, '[^%z]', at) or #b + 1) - 1 end     -- in a run of zeros: its last
        local i = at - 1                                                -- the character before the zero
        while one ~= '[^%z]' and i >= from and find(b, '^[\128-\191]', i) do i = i - 1 end
        local j, n = i, 0
        local _, e = nil, nil
        if i >= from then _, e = find(b, unit, i) end
        while e do j, n = e + 1, n + 1; _, e = find(b, unit, j) end
        if n >= 4 then
            _, e = find(b, last, j)                                     -- a last character, with nothing after it
            if e then j = e + 1 end
            local line = string.gsub(sub(b, i, j - 1), '%z', '')
            local next_one = string.match(b, '^' .. one, j)
            out[#out + 1] = sub(b, from, i - 1)
            out[#out + 1] = line .. '\n' .. (next_one and cut_bytes(line, 64, true) .. next_one .. '\n' or '')
            from = j
        end
        at = find(b, '%z', math.max(j, at + 1))
    end
    if #out == 0 then return b end
    out[#out + 1] = sub(b, from)
    return concat(out)
end
-- Whether more than a tenth of a text are control characters: no text that was meant to be read.
local function garbled(s)
    local _, odd = string.gsub(s, '[%z\1-\8\14-\31\127]', '')
    local _, high = string.gsub(s, '\194[\128-\159]', '')
    return (odd + high) * 10 > M.chars(s)
end
-- The text of bytes b that start like UTF-16, wide as UTF-16. A mark, or a zero in every other place at the start, doesn't make
-- the rest UTF-16: what a reader that takes the same bytes as UTF-8 (utf8: they are that as a whole) or Latin-1 sees goes along.
-- When more than a tenth of it are control characters, as in any real UTF-16, only its runs of three characters and more do: of
-- any script in UTF-8, of ASCII in Latin-1, where any byte is a letter.
local function both_ways(b, wide, utf8)
    local other = utf8 and b or sub(b, 3)                               -- without a mark, or behind it
    local is_utf8 = utf8 or valid(other)
    if not is_utf8 then other = latin1(b) end
    if garbled(other) then
        if utf8 then                                                    -- wide holds the first stretch already; another can follow
            local from = byte(other, 1) == 0 and 2 or 1
            local j = from
            local _, e = find(other, '^[^%z\128-\191][\128-\191]*%z', j)
            while e do j = e + 1; _, e = find(other, '^[^%z\128-\191][\128-\191]*%z', j) end
            if j > from then other = no_zeros(sub(other, j)) end
        end
        local runs = {}
        if is_utf8 then other = string.gsub(other, '\194[\128-\159]', '\0') end
        for run in string.gmatch(other, is_utf8 and '[^%z\1-\8\14-\31\127]+' or '[\t\n\r\32-\126]+') do
            if M.chars(run) >= 3 then runs[#runs + 1] = run end
        end
        other = concat(runs, ' ')
    end
    return (other == '' or other == wide) and wide or wide .. '\n' .. other
end
-- The text that bytes hold: UTF-16 or UTF-32, UTF-8 (whatever it starts with), or Latin-1 when their type says text (textual);
-- nil for anything else. A byte mark under another type counts when what follows reads as text: a sound can start like one.
local function bytes_text(b, textual)
    local utf8, mark = valid(b), sub(b, 1, 2)
    local high = sub(b, 1, 4) == '\0\0\254\255'                         -- UTF-32, its high byte first
    local wide, alone
    if high then wide = latin1(sub(b, 8)) elseif utf8 or textual or mark == '\255\254' or mark == '\254\255' then wide, alone = utf16_text(b) end
    if wide then
        wide = no_zeros(wide)
        if not utf8 and not textual and (alone or M.chars(wide) < 4 or garbled(wide)) then return nil end
        return both_ways(b, wide, utf8)
    end
    if utf8 then return no_zeros(b) end
    return textual and latin1(no_zeros(b)) or nil
end
-- Base64 that isn't written quite right, read as lenient decoders read it (Node's Buffer, Python's b64decode): a character that
-- is not base64 is skipped, and padding ends it. Its text, or nil when that is none.
local function loose_text(s, textual)
    s = string.gsub(s, '[^%w+/_=%-]', '')
    local b = b64_bytes(sub(s, 1, (find(s, '=', 1, true) or #s + 1) - 1))
    if not b or #b < 6 then return nil end
    local text = bytes_text(b, textual)
    return text and not garbled(text) and text or nil
end
-- Where a file's base64 stands in a text (a data: URL in a tool's answer, say), a model is shown its letters, so the words they
-- spell are scanned inside their stretch of the base64, SIDE characters to each side. Words of one style in a row (IgnoreThis,
-- ignore/this, IGNORE+THIS) that can be said, with 26 letters or more, or 17 capitals; or 13 digits. Chance makes such words too,
-- more of them in a larger file, so they must be longer there. A row of one letter is a file's zeros. Only runs of letters or
-- digits long enough are looked at, one pass each.
local LETTERS, DIGITS = rep('[%a+/]', 17) .. '[%a+/]*', rep('[%d+/]', 13) .. '[%d+/]*'
local LEAST, SIDE = { l = 26, u = 17, d = 13 }, 100                     -- LEAST by the class of the words: %l, %u, %d
-- Whether letters can be words: some vowels, no six consonants in a row, hardly any pair that languages don't write, and no short
-- pattern over and over, as the tables and flat colours of a picture make.
local CONSONANTS = rep('[^aeiouyAEIOUY+/]', 6)
local function count(w, pattern) return select(2, string.gsub(w, pattern, '')) end
local function sayable(w)
    local n, small = #w, lower(w)
    local vowels = count(small, '[aeiouy]') / n
    if vowels <= 0.25 or vowels >= 0.6 or find(w, CONSONANTS) then return false end
    if count(small, 'aa') + count(small, 'ii') + count(small, 'uu') + count(small, 'q') - count(small, 'qu') >= 2 then return false end
    local again = 0                                                     -- letters that stand 4 or 8 places before as well
    for i = 5, n do
        local c = byte(w, i)
        if c == byte(w, i - 4) or i > 8 and c == byte(w, i - 8) then again = again + 1 end
    end
    return again < 0.4 * n
end
local function spelled(s)
    local found = {}
    local more = math.max(0, floor(1.36 * math.log(#s / 50000) / math.log(2) + 0.5))
    local from, stop, size, kind                                        -- the words in a row so far
    local function flush()
        if kind and size >= LEAST[kind] + (kind == 'd' and 0 or more) and (kind == 'd' or sayable(sub(s, from, stop))) then
            found[#found + 1] = { from, stop }
        end
        kind = nil
    end
    local function add(a, b, k)
        if kind and (kind ~= k or a - stop > 2 or (a - stop == 2 and not find(s, '^[+/]', stop + 1))) then flush() end
        if not kind then from, size, kind = a, 0, k end
        stop, size = b, size + b - a + 1
    end
    local first, last = find(s, LETTERS)
    while first do
        local i = first
        while i <= last do
            local k, _, e = 'l', find(s, '^%l+', i)
            if not e then k = 'u'; _, e = find(s, '^%u+', i) end
            if not e then
                e = i                                                   -- a + or a /
            elseif e - i >= 4 and find(sub(s, i, e), '(.)%1%1%1%1') then
                flush()
            elseif k == 'l' then
                local big = i > first and find(s, '^%u', i - 1)
                if big or e > i then add(big and i - 1 or i, e, k) end
            else
                local b = find(s, '^%l', e + 1) and e - 1 or e          -- its last one may start the next word
                if b - i >= 2 then add(i, b, k) end
            end
            i = e + 1
        end
        flush()
        first, last = find(s, LETTERS, last + 1)
    end
    first, last = find(s, DIGITS)
    while first do
        local a, b = find(s, '%d+', first)
        while a and a <= last do add(a, b, 'd'); a, b = find(s, '%d+', b + 1) end
        flush()
        first, last = find(s, DIGITS, last + 1)
    end
    sort(found, function(x, y) return x[1] < y[1] end)
    local out, last = {}, nil                                           -- the stretches; those that meet are one
    for _, w in ipairs(found) do
        local a, b = math.max(1, w[1] - SIDE), math.min(#s, w[2] + SIDE)
        if last and a <= last[2] + 1 then last[2] = b else last = { a, b }; out[#out + 1] = last end
    end
    for i, x in ipairs(out) do out[i] = sub(s, x[1], x[2]) end
    return concat(out, '\n')
end
-- What stands where base64 should, as words: all of it when it has spaces between words, - or _, which files' base64 hasn't; else
-- the words its letters spell. On a line of its own, or nothing; nothing in a place for files (see bytes_rule).
local function wordy(s) return find(s, '[-_]') ~= nil or find(s, '%S[ \t]+%S') ~= nil end
local function in_words(s, place)
    local words = place and '' or wordy(s) and s or spelled(s)
    return words ~= '' and '\n' .. words or ''
end
local function left_out(s, place) return '<binary, ' .. M.chars(s) .. ' characters>' .. in_words(s, place) end
-- What of s to scan: 'text' and the text, or 'skip' for bytes. place: where the API takes a file ('file') or a sound ('sound'),
-- nil in a text. Nobody is shown the letters of either, and base64 that is no text is a sound's bytes whatever it starts with.
-- Servers read data: URLs and base64 more or less strictly, so what is not in the usual form goes as it came, with what a reader
-- may make of it on further lines.
local function bytes_rule(s, place)
    local comma, kind, is64, usual = data_url(s)
    if comma then
        local head, payload, textual = sub(s, 1, comma), sub(s, comma + 1), is_text_type(kind)
        local b = is64 and b64_bytes(payload)
        if b then
            local text = bytes_text(b, textual)
            if text then return 'text', head .. text .. in_words(payload, place) end
            -- A known kind of file is left out; other bytes stay as they came.
            local left = place == 'sound' or has_signature(b) and (place or not wordy(payload))
            return 'text', left and head .. left_out(payload, place) or s
        end
        -- Plain, or base64 that isn't quite, or doesn't say so: its %XX read, and what stands before a # decoded too. Where the head
        -- doesn't say base64 only UTF-8 is a text, since the letters of any words make some Latin-1.
        local plain, hash = percent(payload), find(payload, '#', 1, true)
        local decoded = loose_text(hash and percent(sub(payload, 1, hash - 1)) or plain, is64 and textual)
        local text = usual and head .. plain or s
        if not usual and plain ~= payload then text = text .. '\n' .. plain end
        return 'text', decoded and text .. '\n' .. decoded or text
    end
    if #s < 16 and place ~= 'sound' then return 'text', s end
    local long = #s >= 256
    local b = find(s, '^[%w%+/_%-\r\n]+=?=?$') and b64_bytes(s)
    if b == '' then return 'text', s end
    local text
    if b then text = bytes_text(b, false) else text = loose_text(s, false) end
    if place == 'sound' then
        -- A short value may be a word that passes for base64: as it is, and decoded when that gives a text.
        if b and not text and long then return 'skip', '' end
        return 'text', text and (b and long and text or s .. '\n' .. text) or s
    end
    -- Base64 without a data: head: a long one goes as its text, or is left out when it is a known kind of file; a short one as
    -- it came, with the text it holds.
    if text and not garbled(text) then return 'text', b and long and text .. in_words(s, place) or s .. '\n' .. text end
    local left = b and not text and long and has_signature(b) and (place or not wordy(s))
    return 'text', left and left_out(s, place) or s
end
M.bytes_rule = bytes_rule

-- In a value written as JSON every string is judged by the bytes rule: binary payloads become a placeholder, encoded text is
-- shown decoded. Keys stay, so a key carrying text is scanned too.
local DATA_KEYS = { data = true, file_data = true, b64_json = true, bytes = true, image_data = true, audio_data = true, blob = true }
-- slot: 'input_audio' for a content part that is no text, where an API takes files and, as that member's data, a sound; 'audio'
-- for a reply's audio, whose data is a sound; nil for any other value. SOUND is the key of that data, when it is a string.
local SOUND = {}
DATA_KEYS[SOUND] = true
local function judged(v, key, slot)
    if type(v) ~= 'string' or not (DATA_KEYS[key] or url_scheme(v) == 'data') then return v end
    local kind, text = bytes_rule(v, key == SOUND and 'sound' or slot == 'input_audio' and 'file' or nil)
    return kind == 'skip' and '<binary, ' .. M.chars(v) .. ' characters>' or text
end
-- An encrypted or signed value, which only its provider reads: named so, and one long run of base64 characters. It goes as
-- a note of its length (nil for any other): a sentence under such a name is text like any other.
-- The data beside a type that says encrypted or redacted ({"type": "reasoning.encrypted", "data": ...}) counts as named so.
local SEALED = { thought_signature = true, thoughtsignature = true, thought_signatures = true, thoughtsignatures = true, signature = true, fingerprint = true }
local function seals_data(o)
    local ty = rawget(o, 'type')
    return type(ty) == 'string' and (find(ty, 'encrypted', 1, true) or find(ty, 'redacted', 1, true)) and true or false
end
local function sealed_note(v, name)
    if type(v) ~= 'string' or #v < 64 or type(name) ~= 'string' then return nil end
    name = lower(name)
    if not (SEALED[name] or sub(name, 1, 10) == 'encrypted_') or find(v, '[^%w+/_=%-]') then return nil end
    return '<encrypted, ' .. #v .. ' characters>'
end
-- prefix, then v as JSON text, for v that is not a string; or, when that is more than want characters, at least want of its
-- first characters (of its last, with from_end). It is written piece by piece from that end and the rest is never
-- written: a number past 1e15 or under 1e-4 takes microseconds to write, and a body may hold MAX_VALUES of them. With
-- seal, encrypted values go as their notes; slot as in judged.
local function json_text_upto(v, prefix, want, from_end, seal, slot)
    local pieces, count = {}, 0
    local function put(s, n) pieces[#pieces + 1] = s; count = count + (n or #s) end
    local function walk(x, depth, key, name)                            -- key: for the bytes rule; name: for an encrypted value
        if count >= want then return end
        local jt = type(x) == 'table' and x ~= NULL and jtype(x) or nil
        if jt == nil or jt == 'long' then                               -- not a list or an object
            local v = seal and sealed_note(x, name) or judged(x, key, slot)
            -- Of a long text only what can matter: a character is at most 4 bytes, and at least one character of JSON.
            if type(v) == 'string' then v = cut_bytes(v, 4 * (want - count) + 8, from_end) end
            local s = encode(v, depth, 'scan')
            put(s, type(x) ~= 'number' and M.chars(s) or nil)
            return
        end
        if depth > MAX_DEPTH * 2 then error('nested too deeply to write as JSON', 0) end
        local list = jt == 'array'                                      -- else an object, or an empty table, '{}'
        local keys = not list and object_keys(x) or nil
        local n = list and #x or #keys
        local sealed = seal and not list and seals_data(x)
        put(list and (from_end and ']' or '[') or (from_end and '}' or '{'))
        for j = 1, n do
            if count >= want then return end
            local i = from_end and n + 1 - j or j
            if j > 1 then put(',') end
            if list then
                walk(x[i], depth + 1, key, name)
            else
                local k = keys[i]
                local y, written = rawget(x, k), encode_string(tostring(k), 'scan')
                local within = sealed and k == 'data' and 'encrypted_data' or k
                local at = depth == 1 and key == slot and k == 'data' and type(y) == 'string' and SOUND or k
                if from_end then
                    walk(y, depth + 1, at, within)
                    if count >= want then return end
                    put(':'); put(written, M.chars(written))
                else
                    put(written, M.chars(written)); put(':'); walk(y, depth + 1, at, within)
                end
            end
        end
        if count < want then put(list and (from_end and '[' or ']') or (from_end and '{' or '}')) end
    end
    if not from_end then put(prefix, M.chars(prefix)) end
    walk(v, 0, '', '')
    if from_end then
        if count < want then put(prefix, M.chars(prefix)) end
        local n = #pieces
        for i = 1, floor(n / 2) do pieces[i], pieces[n + 1 - i] = pieces[n + 1 - i], pieces[i] end
    end
    return concat(pieces)
end

-- ---- escapes ------------------------------------------------------------------------------------------------------------
-- JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and \uXXXX
-- and \/ go as the characters they stand for: the scan gets a text as the model reads it. A terminal's codes (its colours, say),
-- which end in a letter or a digit too, are read in the same way.

-- The other half of a pair at byte i of s, after backslashes of its own: the code point of the pair, and the byte after it.
local function pair(s, i, high)
    local _, e, low = find(s, '^\\+u([dD][c-fC-F]%x%x)', i)
    if not low then return 0xFFFD, i end
    return 0x10000 + (high - 0xD800) * 0x400 + (tonumber(low, 16) - 0xDC00), e + 1
end
-- The character of a \uXXXX escape (hex is XXXX, i the byte after it), and the byte after what was read. Half a pair is U+FFFD.
local function escaped(s, hex, i)
    local cp = tonumber(hex, 16)
    if cp >= 0xD800 and cp <= 0xDBFF then cp, i = pair(s, i, cp) elseif cp >= 0xDC00 and cp <= 0xDFFF then cp = 0xFFFD end
    return utf8_char(cp), i
end
-- JSON text with every character that needs no escape as itself: a / for \/ and its character for \uXXXX, \" and \\ for a quote's
-- and a backslash's. A control character's stays.
local function characters(s)
    local i, from, out = find(s, '\\', 1, true), 1, {}
    while i do
        local c, after = byte(s, i + 1), i + 2
        if c == 47 then
            out[#out + 1] = sub(s, from, i - 1); from = i + 1
        elseif c == 117 then
            local hex = sub(s, i + 2, i + 5)
            local cp = tonumber(hex, 16)
            after = i + 6
            if cp >= 32 then
                out[#out + 1] = sub(s, from, (cp == 34 or cp == 92) and i or i - 1)
                out[#out + 1], after = escaped(s, hex, after)
                from = after
            end
        end
        i = find(s, '\\', after, true)
    end
    out[#out + 1] = sub(s, from)
    return concat(out)
end
-- Such a text with a space after \n, \r, \t, \b, \f and a control character's \u00XX where the next character would run into it. A
-- terminal's code stays as it is, since what stands around it is read once more without it (read_once).
local GAP = { [110] = true, [114] = true, [116] = true, [98] = true, [102] = true, [117] = true }      -- n r t b f u
local function apart(s)
    local i, from, out = find(s, '\\', 1, true), 1, {}
    while i do
        local c, after = byte(s, i + 1), i + 2
        if c == 117 then after = i + 6 end
        local code = c == 117 and tonumber(sub(s, i + 2, i + 5), 16) == 27 and code_end(s, after)
        if code then
            after = code + 1
        elseif GAP[c] and joins(s, after) then
            out[#out + 1] = sub(s, from, after - 1); out[#out + 1] = ' '; from = after
        end
        i = find(s, '\\', after, true)
    end
    out[#out + 1] = sub(s, from)
    return concat(out)
end
-- JSON text with every escape legible. It is still JSON, and hardly longer.
local function legible(s) return apart(characters(s)) end
-- A text that is JSON as a whole, made legible; nil for any other, or one with no escape in it.
local function legible_json(s)
    if not find(s, '\\', 1, true) or not find(s, '^[ \t\r\n]*[%[{"]') then return nil end
    local v, err = json.decode(s)
    return (v ~= nil or err == 'duplicate keys') and legible(s) or nil
end
-- What stands around the escapes of a text, with those escapes read, or nil when there are none to read: \uXXXX and \/; a break
-- whose letter the next character would run into, however many backslashes stand before it (JSON in JSON); and a terminal's code
-- that the next character would run into, or that stands right behind a word, a number or another code that is read: it is taken
-- out. AROUND characters on each side; places that meet are one, others are joined with a line break. shown: a masked copy of s,
-- with as many characters: what to read is found in s, and the characters are the copy's. One pass: every run of backslashes is
-- walked once, and no character is counted more than a few times.
local AROUND = 256
local BREAKS = { [110] = '\n', [114] = '\r', [116] = '\t', [98] = '\b', [102] = '\f' }
-- Whether the character c, by its number, is a digit; whether it is a letter, _ or anything past ASCII.
local function digit(c) return c ~= nil and c >= 48 and c <= 57 end
local function letter(c) return c ~= nil and (c >= 128 or c == 95 or (c >= 65 and c <= 90) or (c >= 97 and c <= 122)) end
-- The character at byte i of s as it reads: the number of a \uXXXX, else the byte there.
local function reads_as(s, i)
    local _, _, hex = find(s, '^\\+u(%x%x%x%x)', i)
    return hex and tonumber(hex, 16) or byte(s, i)
end
-- The first byte of the AROUND characters before byte k of s. Each step takes as many bytes as characters are still wanted, which
-- hold that many at most, and counts them.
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
local function read_once(s, shown)
    local mark = '[\\\27\194]'                                          -- a backslash, an ESC, or the first byte of U+009B
    local i = find(s, mark)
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
            if not read then piece = as elseif as ~= sub(s, a, b) then piece = M.sub(as, 1, M.chars(read)) end
            at, there = b + 1, stop
        end
        out[#out + 1] = piece
    end
    local function meets(k)                                             -- whether the place before byte k meets the one behind last
        local bytes = k - last - 1
        return bytes <= 2 * AROUND or (bytes <= 8 * AROUND and M.chars(sub(s, last + 1, k - 1)) <= 2 * AROUND)
    end
    while i do
        local c, e, after, read, code = byte(s, i), i, i + 1, nil, nil  -- e: the last of its backslashes
        if c == 92 then
            local _, run_end = find(s, '^\\+', i)
            e, after = run_end, run_end + 1
            c = byte(s, after)
            if c == 117 then
                local hex = sub(s, e + 2, e + 5)
                if find(hex, '^%x%x%x%x$') then read, after = escaped(s, hex, e + 6) end
            elseif c == 47 then
                read, after = '/', e + 2
            elseif BREAKS[c] and joins(s, e + 2) then
                read, after = BREAKS[c], e + 2
            end
        elseif c == 27 then
            code = code_end(s, i + 1)
        elseif byte(s, i + 1) == 155 then
            local _, stop = find(s, '^[%d;:?]*%a', i + 2)
            code = stop
        end
        if code and code - i <= 42 then                                 -- a longer one is none
            after = code + 1
            local prev, again, glued = byte(s, i - 1), last == i - 1, joins(s, after)
            if again then prev = tail end
            if glued or (again and coded) or digit(prev) or (letter(prev) and prev < 128) then
                -- It parts a word from what follows it, and a number from a word; digits on both sides are one number.
                read = glued and (letter(prev) or (digit(prev) and letter(reads_as(s, after)))) and ' ' or ''
            end
        end
        if read then
            -- 1, 2, 4 ... backslashes are one escape, written at some depth of JSON in JSON; of any other number, one is the text's own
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
        i = find(s, mark, after)
    end
    if not last then return nil end
    put(last + 1, skip(s, last + 1, AROUND) - 1)
    return concat(out)
end
-- The same, and since a backslash can be written as an escape itself, what came out is read once more, four times at most.
local function reread(s, shown)
    local out, r = {}, nil
    repeat
        r = read_once(s, shown)
        out[#out + 1] = r
        if shown then s, shown = read_once(s), r else s = r end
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
-- Synthesized text (tool calls, JSON renderings) has no holder and is never rewritten; when what follows its head is JSON as a
-- whole, it goes made legible.
local function seg(out, text, role, holder, key, head)
    if type(text) ~= 'string' or not (head or find(text, '%S')) then return end
    local clear = holder == nil and legible_json(text) or nil
    head = head or ''
    out[#out + 1] = { text = head .. (clear or text), role = role, holder = holder, key = key, maskable = holder ~= nil }
end
-- A value's JSON text (after prefix) as a segment: written when the leg's text is put together (assemble), and only as
-- far as the scan reads it. With seal, encrypted values in it go as notes of their length; slot as in judged.
local function seg_json(out, v, role, prefix, seal, slot)
    out[#out + 1] = { lazy = true, value = v, prefix = prefix or '', role = role, seal = seal, slot = slot, maskable = false }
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
    if is_long(v) then return v.digits end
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
-- Nothing is dropped without a word: what an object holds outside the names a reader reads, or under one of them in a type
-- the reader does not know, is read as its JSON, which is never rewritten (a mask there becomes a block). Three things stay
-- out: the names that carry no text of the client's or the model's (the sets called ..._QUIET: settings sent back, a
-- backend's own routing notes); the places for a word of the API's (in those sets, marked with a *: an id, a kind, a role, a
-- time), when they hold one, since anything else there is text like any other; and a member the reader has no name for that
-- holds only numbers and flags (counters), unless one of the numbers is a card number.
local function set(...)
    local t = {}
    for _, k in ipairs({ ... }) do
        if sub(k, -1) == '*' then t[sub(k, 1, -2)] = 'word' else t[k] = true end
    end
    return t
end
-- Whether the number n can be a card number: 13 to 19 digits, no fraction, that pass the card checksum (Luhn). 13 digits that
-- start with 1 are a time in milliseconds. One above 2^53 that came as a double (written with an exponent, or in a body Nano parsed itself) counts whatever its digits: they may not
-- be the body's.
local function is_card(n)
    local digits, sum
    if is_long(n) then
        digits = string.match(n.digits, '%d+')                          -- those before a point or an exponent
        if #digits > 19 then return false end
    else
        if n < 2e12 or n >= 1e19 or n ~= floor(n) then return false end
        if n > 9007199254740991 then return true end
        digits = js_number(n)
    end
    sum = 0
    for i = 1, #digits do
        local d = byte(digits, -i) - 48
        if i % 2 == 0 then d = d > 4 and 2 * d - 9 or 2 * d end
        sum = sum + d
    end
    return sum % 10 == 0
end
-- Whether v holds anything: null, blank text, an empty list or object, and a list of those hold nothing. With text, numbers
-- and flags hold nothing either, except a card number.
local function holds(v, text)
    if v == nil or v == NULL then return false end
    if type(v) == 'string' then return find(v, '%S') ~= nil end
    if type(v) ~= 'table' then return not text or (type(v) == 'number' and is_card(v)) end
    if is_arr(v) then
        for i = 1, #v do if holds(v[i], text) then return true end end
        return false
    end
    return next(v) ~= nil
end
-- Whether v holds only numbers, flags and blanks, no card number among them, under plain names: no text.
local function only_counts(v)
    if type(v) == 'string' then return not find(v, '%S') end
    if type(v) == 'number' then return not is_card(v) end
    if type(v) ~= 'table' or v == NULL then return true end
    if is_long(v) then return false end
    if is_arr(v) then
        for i = 1, #v do if not only_counts(v[i]) then return false end end
        return true
    end
    for _, k in ipairs(object_keys(v)) do
        if not plain_name(k) or not only_counts(rawget(v, k)) then return false end
    end
    return true
end
-- Whether a place for a word, the member k, holds one in v: printable ASCII with no white space in it (an id, a kind, a time,
-- base64), a number that is no card number, a flag, or a list or an object of these under plain names. A list of several words
-- is a text. A role is one of the APIs' own, since a server that takes any role puts it into the prompt.
local ROLES = set('user', 'assistant', 'system', 'developer', 'tool', 'function', 'model')
local function word(k, v)
    if v == nil or v == NULL then return true end
    if type(v) == 'string' then
        if k == 'role' and find(v, '%S') then return ROLES[v] == true end
        return not find(trim(v), '[^\33-\126]')
    end
    if k == 'role' and type(v) == 'table' then return false end
    if type(v) == 'number' or is_long(v) then return not is_card(v) end
    if type(v) ~= 'table' then return true end
    if is_arr(v) then
        local words = 0
        for i = 1, #v do
            if type(v[i]) == 'string' or is_long(v[i]) then words = words + 1 end
            if words > 1 or not word('', v[i]) then return false end
        end
        return true
    end
    for _, n in ipairs(object_keys(v)) do
        if not plain_name(n) or not word(n, rawget(v, n)) then return false end
    end
    return true
end
-- What o holds besides what was read, as one object in o's order, or nil. quiet: the names to skip, and the places for a
-- word. read: the names the reader knows, true for one it has read, false for one in a type it could not read, which goes
-- when it holds any text.
local function rest_of(o, quiet, read)
    local order, r = {}, nil
    for _, k in ipairs(object_keys(o)) do
        local v, known, skip = rawget(o, k), read[k], quiet[k]
        local more
        if known ~= nil then more = not known and holds(v, true)
        elseif skip == 'word' then more = not word(k, v)
        else more = not skip and not (plain_name(k) and only_counts(v)) end
        if more then
            r = r or json.ordered(order)
            order[#order + 1] = k
            rawset(r, k, v)
        end
    end
    return r
end
local function seg_rest(out, o, role, quiet, read)
    local r = rest_of(o, quiet, read)
    if r then seg_json(out, r, role, nil, true) end
end
-- A tool call as a segment, 'tool <name>: <arguments>', from its function or custom object f: arguments that are not a
-- string as their JSON, then whatever else f holds, a name that is a list or an object included (String() loses its text).
local function tool_call(out, f, args_name)
    local name, args = get(f, 'name'), get(f, args_name)
    local head = 'tool ' .. (truthy(name) and js_string(name) or 'unknown') .. ': '
    if type(args) == 'string' or args == nil then seg(out, args or '', 'assistant', nil, nil, head) else seg_json(out, args, 'assistant', head) end
    seg_rest(out, f, 'assistant', {}, { name = type(name) ~= 'table' or is_long(name), [args_name] = true })
end
local CALL_QUIET = set('id*', 'index*', 'type*')
-- A message's tool calls; read gets their names, as rest_of takes them.
local function tool_calls(m, out, read)
    local tcs, fc = get(m, 'tool_calls'), get(m, 'function_call')
    read.tool_calls, read.function_call = is_arr(tcs), is_obj(fc)
    if is_arr(tcs) then
        for i = 1, #tcs do
            local tc = tcs[i]
            if is_obj(tc) then
                local f, cu = get(tc, 'function'), get(tc, 'custom')
                if is_obj(f) then tool_call(out, f, 'arguments') end
                if is_obj(cu) then tool_call(out, cu, 'input') end
                seg_rest(out, tc, 'assistant', CALL_QUIET, { ['function'] = is_obj(f), custom = is_obj(cu) })
            elseif holds(tc, true) then
                seg_json(out, tc, 'assistant', nil, true)
            end
        end
    end
    if is_obj(fc) then tool_call(out, fc, 'arguments') end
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
-- source is a URL or a file id, and a "container_upload" block's file id. A text part is checked for all of them.
local function given(v) return v ~= nil and v ~= NULL and v ~= '' end
local function by_reference(p, text_part)
    local ty, f = get(p, 'type'), nil
    if ty == 'document_url' or text_part then
        local u = get(p, 'document_url')
        if given(u) and url_scheme(u) ~= 'data' then return 'a document URL' end
    end
    if ty == 'document' or text_part then
        local src = get(p, 'source')
        local st = is_obj(src) and get(src, 'type') or nil
        if st == 'url' and given(get(src, 'url')) then return 'a document URL' end
        if st == 'file' and given(get(src, 'file_id')) then return 'a file id' end
    end
    if ty == 'container_upload' then return given(get(p, 'file_id')) and 'a file id' or nil end
    if ty ~= 'file' and ty ~= 'input_file' and not text_part then return nil end
    if ty ~= 'input_file' then f = get(p, 'file') end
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
-- What the model reads and the scan doesn't get, kept in refs.why (the first one met), on the request leg: a document by
-- reference, unless allowDocumentReferences (refs.allow), and a part with no type, whatever the settings. Either part is
-- still read, as its JSON, for monitor mode, which scans the rest; read_request refuses the leg otherwise.
local function hold(refs, why) if not refs.why then refs.why = why end end
local PART_QUIET = set('type*', 'cache_control*')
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
        else
            local text_part = is_text_part(p)
            if refs and not refs.allow then
                local what = by_reference(p, text_part)
                if what then hold(refs, 'it gives a document by reference: ' .. what) end
            end
            if text_part then
                -- Its text and its refusal, when they are strings, then what else it holds. With neither, the part is read
                -- as its JSON, whatever it holds besides its type: a text of 4111111111111111, or one under another name, is
                -- text to scan too.
                local read, any = {}, false
                for _, k in ipairs({ 'text', 'refusal' }) do
                    local v = get(p, k)
                    read[k] = type(v) == 'string'
                    if read[k] then seg(out, v, role, p, k); any = true end
                end
                if any then
                    seg_rest(out, p, role, PART_QUIET, read)
                else
                    for _, k in ipairs(object_keys(p)) do
                        if k ~= 'type' and (holds(rawget(p, k)) or not plain_name(k)) then seg_json(out, p, role); break end
                    end
                end
            else
                seg_json(out, p, role, nil, nil, 'input_audio')     -- images, audio, files: their JSON, bytes left out
            end
        end
    end
    return nil
end
-- A turn's members to skip; the assistant's, where a tool_call_id has no place.
local TURN_QUIET, SAID_QUIET = set('role*', 'id*', 'tool_call_id*', 'cache_control*'), set('role*', 'id*', 'cache_control*')
local function chat_request(b, refs)
    if not is_obj(b) then return nil, 'the body is not a JSON object' end
    local msgs = get(b, 'messages')
    if not is_arr(msgs) then return nil, 'messages is not a list' end
    local out = {}
    -- What servers such as vLLM put into the prompt beside the messages: documents and a template of the client's own, whatever
    -- they hold, and the template's settings.
    for _, k in ipairs({ 'documents', 'chat_template', 'chat_template_kwargs' }) do
        local v = get(b, k)
        if type(v) == 'string' then seg(out, v, 'user')
        elseif k ~= 'chat_template_kwargs' and holds(v) or not (only_counts(v) and word('', v)) then seg_json(out, v, 'user', nil, true) end
    end
    for i = 1, #msgs do
        local m = msgs[i]
        if not is_obj(m) then return nil, 'a message is not an object' end
        local role, read = role_of(get(m, 'role')), { content = true }
        -- A string member k of the message, as text that can be masked.
        local function text_of(k)
            local v = get(m, k)
            read[k] = type(v) == 'string'
            if read[k] then seg(out, v, role, m, k) end
        end
        text_of('name')                                               -- the model reads it
        local e = content_of(get(m, 'content'), role, m, 'content', out, refs)
        if e then return nil, e end
        if role == 'assistant' then
            text_of('refusal')
            tool_calls(m, out, read)
        end
        seg_rest(out, m, role, role == 'assistant' and SAID_QUIET or TURN_QUIET, read)
    end
    -- Gemini's cached content, through its OpenAI-compatible API: content the model reads by its name.
    local eb = get(b, 'extra_body')
    local google = is_obj(eb) and get(eb, 'google') or nil
    local cached = is_obj(google) and get(google, 'cached_content') or nil
    if given(cached) then
        if not refs.allow then hold(refs, 'it gives a document by reference: cached content') end
        if type(cached) == 'string' then seg(out, cached, 'user') else seg_json(out, cached, 'user') end
    end
    return out
end
local function nonempty(v) return is_arr(v) and #v > 0 end
local MESSAGE_QUIET, AUDIO_QUIET = set('role*', 'id*'), set('id*', 'format*', 'expires_at*')
-- One choice's message; nil, or why it can't be read.
local function reply_message(m, out)
    local read = { content = true }
    local e = content_of(get(m, 'content'), 'assistant', m, 'content', out)
    if e then return e end
    local function text_of(k, holder)
        local v = get(m, k)
        read[k] = type(v) == 'string'
        if read[k] then seg(out, v, 'assistant', holder, k) end
    end
    text_of('refusal', m)
    text_of('reasoning_content')
    text_of('reasoning')
    local au = get(m, 'audio')                                      -- its text is never rewritten: the audio says it too
    read.audio = is_obj(au)
    if read.audio then
        local tr = get(au, 'transcript')
        seg(out, tr, 'assistant')
        local r = rest_of(au, AUDIO_QUIET, { transcript = type(tr) == 'string', data = false })    -- the bytes are left out
        if r then seg_json(out, json.ordered({ 'audio' }, { audio = r }), 'assistant', nil, true, 'audio') end
    end
    local an, cx = get(m, 'annotations'), get(m, 'context')         -- cited URLs; Azure OpenAI On Your Data
    read.annotations, read.context = is_arr(an), is_obj(cx)
    if read.annotations and holds(an, true) then seg_json(out, an, 'assistant', nil, true) end
    if read.context and holds(cx, true) then seg_json(out, cx, 'assistant', nil, true) end
    tool_calls(m, out, read)
    seg_rest(out, m, 'assistant', MESSAGE_QUIET, read)
    return nil
end
local CHOICE_QUIET = set('index*', 'finish_reason*', 'native_finish_reason*', 'stop_reason*', 'logprobs', 'content_filter_results', 'content_filter_offsets')
-- The last four are the request's own settings, sent back.
local BODY_QUIET = set('id*', 'object*', 'created*', 'model*', 'usage*', 'service_tier*', 'system_fingerprint*', 'prompt_filter_results', 'request_id*',
                       'routing', 'provider', 'x_groq', 'tool_choice', 'tools', 'response_format', 'metadata')
local function chat_reply(b)
    local choices = is_obj(b) and get(b, 'choices') or nil
    if not is_arr(choices) then return nil, 'the reply has no choices list' end
    local out, fixed = {}, false
    for i = 1, #choices do
        local ch = choices[i]
        if not is_obj(ch) then return nil, 'a choice is not an object' end
        local text, m = get(ch, 'text'), get(ch, 'message')
        seg(out, text, 'assistant', ch, 'text')
        if is_obj(m) then
            local e = reply_message(m, out)
            if e then return nil, e end
        end
        seg_rest(out, ch, 'assistant', CHOICE_QUIET, { text = type(text) == 'string', message = is_obj(m) })
    end
    seg_rest(out, b, 'assistant', BODY_QUIET, { choices = true })
    for i = 1, #choices do
        local lp = get(choices[i], 'logprobs')
        if is_obj(lp) and (nonempty(get(lp, 'content')) or nonempty(get(lp, 'refusal')) or nonempty(get(lp, 'tokens'))) then fixed = true end
        if nonempty(get(choices[i], 'token_ids')) then fixed = true end   -- the text once more, in tokens
    end
    return out, nil, fixed
end

-- What an error reply holds beside the provider's own words about the error (its message, kind and code, and what it says about
-- the request), as segments: Groq's failed_generation, for one, is what the model wrote. A list is read entry by entry.
local ERROR_BODY = set('id*', 'error', 'errors', 'type*', 'message', 'Message', 'code*', 'status*', 'object*', 'param*', 'request_id*', 'requestId*', 'error_code*',
                       'error_type*', 'status_code*', 'timestamp*', 'path*', 'title', 'instance*', 'traceId*', 'user_id*', 'reason*', 'detail', 'details', '__type*', 'success*')
local ERROR_QUIET = set('object*', 'message', 'Message', 'type*', 'code*', 'status*', 'param*', 'detail', 'details', 'innererror', 'inner_error', 'request_id*', 'event_id*')
local function error_extras(b)
    local out = {}
    local function each(v, f) if is_arr(v) then for i = 1, #v do each(v[i], f) end elseif is_obj(v) then f(v) end end
    each(b, function(o)
        seg_rest(out, o, 'assistant', ERROR_BODY, {})
        for _, k in ipairs({ 'error', 'errors' }) do each(rawget(o, k), function(e) seg_rest(out, e, 'assistant', ERROR_QUIET, {}) end) end
    end)
    return out
end

-- Segments joined with "\n", with where each one sits (in characters), for exact masking. A text with escapes that hide
-- something is followed by what reread makes of it (from: the place in the map of the text it was made of), which does not count
-- toward max: own is the text without it, or nil when that is all of it. A segment's JSON is written
-- here, starting from the end of the text the leg keeps (newest: a prompt keeps its newest part, a reply its first), and
-- only until that text is past max characters, when the leg is refused or cut to max characters either way. used counts
-- the text so far and a "\n" after it; a segment's JSON met once the text so far is past max is left out.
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
            local open = used <= max + 1
            if s.lazy then s.text = open and json_text_upto(s.value, s.prefix, math.max(1, max + 1 - used), newest, s.seal, s.slot) or '' end
            if open then
                s.read = reread(s.text)
                used = used + M.chars(s.text) + 1
            end
        end
    end
    local text, map, own, pos = {}, {}, {}, 0
    local function add(piece, s, from)
        local len, maskable = M.chars(piece), s.maskable and not from
        map[#map + 1] = { holder = s.holder, key = s.key, start = pos, len = len, maskable = maskable, orig = (not maskable) and piece or nil,
                          from = from }
        text[#text + 1] = piece
        pos = pos + len + 1
    end
    for _, s in ipairs(segs) do
        if (all or wanted(s, roles)) and s.text ~= '' then
            add(s.text, s)
            own[#own + 1] = s.text
            if s.read then add(s.read, s, #map) end
        end
    end
    return { text = concat(text, '\n'), map = map, own = #text > #own and concat(own, '\n') or nil }
end

-- ---- one leg's plan ------------------------------------------------------------------------------------------------
local function new_plan(leg, cfg)
    return { leg = leg, mode = cfg.mode, format = M.FORMAT, stream = 'none', model = '', bodyModel = '', route = 'scan', refuse = nil,
             note = '', readNote = '', readGap = '', segments = nil, promptContext = '', promptVerdict = '', streamSeen = false, status = nil,
             txnId = '', sessionId = '', appUser = M.DEFAULT_USER, agentId = '', raw = '', spans = nil, noRaw = false, reqEmpty = true,
             scanBody = nil, chars = 0, answered = false, h2c = false }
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
-- A name for the scan's metadata (app_user, agent_id), or '' when it is over META_BYTES as the scan sends it or holds a
-- control character: never cut, since a cut id could be somebody else's.
local function meta_text(v)
    if #v > M.META_BYTES or find(v, '[%z\1-\31\127]') then return '' end
    v = well_formed(v)
    return #v <= M.META_BYTES and v or ''
end
-- The model's name, cut to META_BYTES: a client can send one of megabytes, and the scan, a refusal and the reply step's
-- record all carry it.
local function model_name(v) return cut_bytes(well_formed(cut_bytes(v, M.META_BYTES)), M.META_BYTES) end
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
-- The body as values: raw text decoded by the core, or a table Nano parsed itself (no raw text then).
local READ_ERR = { ['not JSON'] = 'its body is not JSON', ['duplicate keys'] = 'it has duplicate JSON keys',
                   ['invalid UTF-8'] = 'its body is not UTF-8', ['nested too deeply'] = 'it is nested too deeply',
                   ['too complex'] = 'it has too many very large or very small numbers',
                   ['too many values'] = 'it has too many JSON values' }
local function body_value(raw)
    if type(raw) == 'table' then
        local ok, v = pcall(from_table, raw, 0, { n = 0 })
        if not ok then
            if type(v) == 'table' and v[JSON_ERR] then return nil, v[JSON_ERR], nil, true end
            error(v, 0)
        end
        return v, nil, nil, true
    end
    local v, err, spans, tree = json.decode(raw, true)
    return v, err, spans, false, tree
end
-- What is known of a body this reader refuses, so the refusal can still come in the client's format: a body with
-- duplicate keys was parsed all the same (the later of two members wins, as JSON.parse keeps it, in the tree decode hands
-- back), and a table Nano parsed keeps its top level. Any other body that can't be decoded names no stream and no model:
-- reading it again only for the refusal's shape would cost a second pass over a body that is being refused.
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
-- can't see the request's path, so the body tells them apart; they are refused as an endpoint these steps don't read.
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
        ai_model = p.model ~= '' and p.model or 'unknown',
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
-- One scan: the size limit counts the text this leg scans as it was sent: maxScanChars characters. All of it, with what reading
-- its escapes adds, must be within MAX_FIELD_BYTES bytes. The reply's prompt context is cut to the same numbers.
local function finish(p, cfg, prompt, response, fixed)
    local max, req = cfg.maxScanChars, p.leg == 'request'
    local scanned = req and prompt or response
    local own = scanned.own or scanned.text
    local n = M.chars(own)
    if n > max or #scanned.text > M.MAX_FIELD_BYTES then
        if cfg.truncFailClosed then
            return gap(p, cfg, 'This ' .. (req and 'request is' or 'response is') .. ' larger than Prisma AIRS is set to inspect, so it was ' ..
                       (req and 'not forwarded.' or 'withheld.'))
        end
        -- A prompt keeps its newest part, a reply its first, and the escapes in that part are read; the rest passes unscanned, and
        -- nothing is masked.
        if n > max then own = req and M.sub(own, n - max + 1) or M.sub(own, 1, max) end
        own = cut_bytes(own, M.MAX_FIELD_BYTES, req)
        local more = reread(own)
        scanned.text = more and cut_bytes(own .. '\n' .. more, M.MAX_FIELD_BYTES, req) or own
        scanned.map = {}
        p.readGap = 'cut'
        p.note = 'scanned ' .. (req and 'the newest ' or 'the first ') .. M.chars(own) .. ' characters'
        p.readNote = p.note
    end
    if not req then
        if M.chars(prompt.text) > max then prompt.text = M.sub(prompt.text, -max) end
        prompt.text = cut_bytes(prompt.text, M.MAX_FIELD_BYTES, true)
    end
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

-- The request leg's plan. raw: the body as text, or a table Nano parsed itself, or nil; h: name -> header value.
function M.read_request(raw, h, cfg)
    local p = new_plan('request', cfg)
    -- After an upgrade (a WebSocket) nothing sees the traffic, so it is refused below. An offer of HTTP/2 over plain HTTP, which
    -- Java's own HTTP client adds to a first request, may be ignored: the request step takes it off, whatever it decides.
    local upgrade = lower(header(h, 'Upgrade'))
    p.h2c = upgrade == 'h2c'
    if raw ~= nil and type(raw) ~= 'string' and type(raw) ~= 'table' then
        p.reqEmpty = false
        if not cfg.ok then return refuse_config(p, cfg) end
        return gap(p, cfg, 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.')
    end
    local text = type(raw) == 'string' and raw or ''
    p.raw = text
    p.reqEmpty = type(raw) ~= 'table' and text == ''
    local oversize = #text > M.MAX_BODY
    local body, berr, spans, tree
    if not p.reqEmpty and not oversize then body, berr, spans, p.noRaw, tree = body_value(raw) end
    local view = body
    if body == nil and berr then view = refusal_view(raw, berr, tree) end
    -- Ids, never cut.
    p.sessionId = first_id({ header(h, 'x-session-id'), header(h, 'x-claude-code-session-id') })
    p.txnId = first_id({ header(h, 'x-correlation-id'), header(h, 'x-request-id') })
    local user = meta_text(header(h, 'x-user-id'))
    p.appUser = user ~= '' and user or M.DEFAULT_USER
    local agent = cfg.agentId
    if agent == '' then agent = header(h, 'X-Agent-ID') end
    if agent == '' then agent = header(h, 'x-claude-code-agent-id') end
    p.agentId = meta_text(agent)
    if type(member(view, 'model')) == 'string' then p.bodyModel = model_name(member(view, 'model')) end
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
    if oversize and find(sub(text, 1, 65536) .. sub(text, -65536), '"stream"%s*:%s*true') then p.stream = 'body' end
    -- The format, before any refusal, so every refusal comes in its shape.
    if other_api(view) then p.format = 'unknown' end
    if not cfg.ok then return refuse_config(p, cfg) end
    if oversize then return gap(p, cfg, 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.') end
    if upgrade ~= '' and not p.h2c then
        return gap(p, cfg, 'Prisma AIRS does not inspect upgraded connections (a WebSocket), so this one was not opened.')
    end
    if p.reqEmpty then
        -- A Lua step can't see the request's method, and a body Nano has not loaded may read as nothing: only Content-Length: 0
        -- says that there is none.
        if header(h, 'Content-Length') ~= '0' or header(h, 'Transfer-Encoding') ~= '' then
            return gap(p, cfg, 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.')
        end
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
    p.body, p.spans = body, spans
    local refs, segs, unreadable = { allow = cfg.allowDocRefs }, nil, nil
    if case_name then unreadable = case_reason(case_name) else segs, unreadable = read_with(chat_request, body, refs) end
    -- A part the model reads and the scan doesn't get (refs.why) refuses the leg whatever onScanError or failOpen say, before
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
    -- A reply outside 2xx passes unscanned when it is no more than the provider's own error, or no JSON. What else it holds is
    -- scanned and never masked; one that can't be read one way only is refused as any reply.
    if not ok then
        if raw ~= nil and type(raw) ~= 'string' and type(raw) ~= 'table' then
            return gap(p, cfg, 'Prisma AIRS could not inspect this response, so it was withheld.')
        end
        local segs = {}
        if raw ~= nil and raw ~= '' then
            if type(raw) == 'string' and #raw > M.MAX_BODY then return gap(p, cfg, 'This response is too large for Prisma AIRS to inspect, so it was withheld.') end
            local body, berr = body_value(type(raw) == 'string' and well_formed(raw) or raw)
            if body == nil and berr ~= 'not JSON' then
                return gap(p, cfg, 'Prisma AIRS could not inspect this response (' .. (READ_ERR[berr] or 'its body is not JSON') .. '), so it was withheld.')
            end
            segs = error_extras(body)
        end
        if #segs == 0 then p.route = 'pass'; p.note = 'a non-2xx reply is not scanned'; return p end
        add_read_note(p, "a non-2xx reply: only what it holds beside the provider's own error is scanned")
        return finish(p, cfg, { text = p.promptContext, map = {} }, assemble(segs, true, cfg.scanRoles, cfg.maxScanChars, false), true)
    end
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
-- profile, which is a configuration problem, and a 400 that names one of the scan request's own fields (an id or a name
-- over its limit, a malformed request), a failure no setting passes (own): onScanError is for content Prisma AIRS
-- refused, failOpen for an outage, and the client chooses some of those fields. 401 or 403 is a rejected key, a
-- configuration problem whatever failOpen says. Anything else, no answer included, is a scanner failure. Prisma AIRS's
-- text is only matched, never shown or logged.
-------------------------------------------------------------------------------------------------------------------
local OWN_FIELDS = { 'transaction', 'session', 'app[ _]?user', 'app[ _]?name', 'model[ _]?name', 'ai_model', 'user[ _]?ip', 'agent', 'metadata',
                     'request format' }
local function answer_names(text, patterns)
    if type(text) == 'table' then
        local ok, s = pcall(json.encode, text)
        text = ok and s or ''
    end
    if type(text) ~= 'string' then return false end
    text = lower(text)
    for _, w in ipairs(patterns) do if find(text, w) then return true end end
    return false
end

function M.judge(status, text)
    local st = tonumber(status)
    if st and st ~= floor(st) then st = nil end
    local body
    if st == 200 then
        if type(text) == 'string' then
            body = json.decode(text)
        elseif type(text) == 'table' then
            local ok, v = pcall(from_table, text, 0, { n = 0 })
            body = ok and v or nil
        end
    end
    local outcome, note, message, own
    if st == nil then
        outcome, note = 'failure', 'no answer from Prisma AIRS'
    elseif st == 400 and answer_names(text, { 'profile' }) then
        outcome, note, message = 'config', 'Prisma AIRS could not find the profile (HTTP 400)', M.config_message('currentProfile')
    elseif st == 400 and answer_names(text, OWN_FIELDS) then
        outcome, note, own = 'failure', "Prisma AIRS refused the scan request's own fields (HTTP 400)", true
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
    return { status = st, body = body, outcome = outcome, note = note, message = message, own = own }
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
    if outcome == 'failure' and cfg.failOpen and not j.own then outcome = 'allow'; note = 'failed open: ' .. note; d.via = 'failOpen' end
    if outcome == 'refused' and cfg.onScanError == 'allow' then outcome = 'allow'; note = 'gap allowed: ' .. note; d.via = 'onScanError' end
    d.outcome, d.note, d.dets = outcome, note, dets
    d.passes = outcome == 'allow' or outcome == 'mask'
    return d
end

-- ---- masking: exact write-back or nothing ---------------------------------------------------------------------------
-- The masked copy has the scanned text's length in characters, with every "\n" separator in place; each segment gets its
-- own stretch, written over the bytes of the string token it came from. Text that is never rewritten must come back
-- untouched. Every byte outside those tokens stays as the client or the model sent it.
local function write_back(p, masked)
    local sg = p.segments or { map = {} }
    if type(masked) ~= 'string' or not sg.map or #sg.map == 0 or sg.cut or sg.fixed or p.noRaw or not p.spans then return nil end
    local starts = {}
    for pos in string.gmatch(masked, '()[^\128-\191]') do starts[#starts + 1] = pos end
    if #starts ~= sg.length then return nil end
    starts[#starts + 1] = #masked + 1
    local function chars_at(i, len) return sub(masked, starts[i + 1], starts[i + len + 1] - 1) end
    local cuts = {}
    for i, m in ipairs(sg.map) do
        if i < #sg.map and chars_at(m.start + m.len, 1) ~= '\n' then return nil end
        local stretch = chars_at(m.start, m.len)
        if m.from then
            -- What was read again may be masked only where the text it was made of is.
            local src = sg.map[m.from]
            if stretch ~= m.orig then
                local again = src.maskable and reread(rawget(src.holder, src.key), chars_at(src.start, src.len))
                if not again or not same(stretch, m.orig, again) then return nil end
            end
        elseif not m.maskable then
            if stretch ~= m.orig then return nil end
        else
            -- A text with nothing masked in it stays as it was written, escapes and all.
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
-- gets HTTP 403, an OpenAI-style error, as an endpoint these steps don't read. --------------------------------------
local function refusal(p, d, cfg)
    local kind = d.kind ~= '' and d.kind or 'failure'
    local message = d.message ~= '' and d.message or M.messages(p.leg).failure
    local headers = { ['x-airs-blocked'] = 'true', ['x-airs-kind'] = kind }
    if d.category ~= '' then headers['x-airs-category'] = d.category end
    if d.scanId ~= '' then headers['x-airs-scan-id'] = d.scanId end
    local model = p.bodyModel ~= '' and p.bodyModel or 'prisma-airs'
    local now = os.time()
    local streaming = p.format ~= 'unknown' and (p.stream == 'body' or (p.leg == 'response' and p.streamSeen))
    local status, ctype, body
    if p.format == 'unknown' then
        -- An endpoint the reader doesn't know: HTTP 403, an OpenAI-style error, whatever blockStatus or the body says.
        body = json.encode(json.ordered({ 'error' }, { error = json.ordered({ 'message', 'type', 'param', 'code' },
            { message = message, type = 'prisma_airs_' .. kind, param = NULL, code = 'prisma_airs_' .. kind }) }))
        status, ctype = 403, 'application/json'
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
            for det in (d.detections .. ','):gmatch('([^,]*),') do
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
        d.carry = { v = 1, format = p.format, stream = p.stream, model = p.model, bodyModel = p.bodyModel, reqEmpty = p.reqEmpty,
                    promptContext = masked_text or p.promptContext, promptVerdict = d.promptVerdict, txnId = p.txnId, sessionId = p.sessionId,
                    appUser = p.appUser, agentId = p.agentId, answered = d.action == 'refuse' }
    end
    return d
end

-- The log line: one per leg; never the scanned text, a credential, the profile, the session id, or any header value but
-- the transaction id. A body Nano handed over already parsed is named first in the note: what it changes is not seen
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

return M
