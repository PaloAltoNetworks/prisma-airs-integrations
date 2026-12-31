-- The core's own JSON: arrays and objects kept apart, null kept, duplicate keys and bad UTF-8 refused, and each
-- string's byte range in the raw text kept for exact masking.
local t = require('t')
local core = require('core')
local json = core.json

local S = {}

function S.round_trip_keeps_arrays_objects_null_and_order()
    local v, err = json.decode('{"b":[1,2.5e3,null,true,{}],"a":"","c":[]}')
    t.eq(err, nil)
    t.ok(json.is_object(v))
    t.ok(json.is_array(v.b))
    t.eq(v.b[2], 2500)
    t.ok(v.b[3] == json.null)
    t.ok(json.is_object(v.b[5]))
    t.ok(json.is_array(v.c))
    t.eq(json.encode(v), '{"b":[1,2500,null,true,{}],"a":"","c":[]}')
end

function S.duplicate_keys()
    local v, err = json.decode('{"a":1,"a":2}')
    t.eq(v, nil)
    t.eq(err, 'duplicate keys')
    local _, err2 = json.decode('{"x":{"a":1,"b":{"a":2}},"y":{"a":3}}')
    t.eq(err2, nil, 'the same key in different objects is fine')
end

-- Go's encoding/json and ASP.NET match member names without case (Go also folds U+017F to s and U+212A to k; .NET
-- uppercases U+0131 to I), and the later member wins: two names that fold the same are duplicates.
function S.duplicate_keys_that_fold_the_same()
    for _, s in ipairs({
        '{"messages":[],"Messages":[]}',
        '{"role":"user","content":"a","Content":"b"}',
        '{"role":"system","Role":"user"}',
        '{"messages":[],"me\197\191\197\191ages":[]}',
        '{"messages":[],"me\\u017f\\u017fages":[]}',
        '{"key":1,"\226\132\170ey":2}',
        '{"id":1,"\196\177d":2}',
        '{"id":1,"\196\176d":2}',
    }) do
        local v, err = json.decode(s)
        t.eq(v, nil, s)
        t.eq(err, 'duplicate keys', s)
    end
    local v, err = json.decode('{"message":1,"messages":2,"Model":3,"model2":4,"\195\169":5,"\195\137":6}')
    t.eq(err, nil, 'names that differ by more than ASCII case or those four letters stay distinct')
    t.eq(v.messages, 2)
    t.eq(select(2, json.decode('{"a":1,"A":2')), 'not JSON', 'reported only when the JSON is otherwise valid')
end

function S.unicode_escapes()
    local v = json.decode('["\\ud83d\\ude00","\\u00e9","\\ud800x","\\n\\t\\"\\\\\\/"]')
    t.eq(v[1], '\240\159\152\128')
    t.eq(v[2], '\195\169')
    t.eq(v[3], '\239\191\189x', 'a lone surrogate becomes U+FFFD')
    t.eq(v[4], '\n\t"\\/')
end

function S.invalid_utf8()
    t.eq(select(2, json.decode('["\255"]')), 'invalid UTF-8')
    t.eq(select(2, json.decode('["\192\175"]')), 'invalid UTF-8', 'an overlong form')
    t.eq(select(2, json.decode('["\237\160\128"]')), 'invalid UTF-8', 'an encoded surrogate')
    t.eq(select(2, json.decode('["\244\144\128\128"]')), 'invalid UTF-8', 'past U+10FFFF')
    t.eq(select(2, json.decode('["h\195\169llo"]')), nil)
end

function S.depth_limit()
    t.eq(select(2, json.decode(string.rep('[', 64) .. string.rep(']', 64))), nil)
    t.eq(select(2, json.decode(string.rep('[', 65) .. string.rep(']', 65))), 'nested too deeply')
end

function S.not_json()
    for _, s in ipairs({ '', ' ', '{', '{"a":1} x', '{"a":01}', "{'a':1}", '{"a":1,}', '[1,]', 'nul', '"a\nb"', '{"a" 1}', '-', '1.', '.5', '1e' }) do
        local v, err = json.decode(s)
        t.eq(v, nil, s)
        t.eq(err, 'not JSON', s)
    end
end

-- LuaJIT's tonumber gives nil past a six-digit exponent. A nil would drop an object member or end an array early, so
-- what follows it would never be scanned: such a number makes the body not JSON.
function S.numbers_luajit_cannot_read_are_not_json()
    for _, s in ipairs({ '[1e9999999]', '{"a":1E+9999999}', '[-1e9999999]', '[0e99999999]', '[1.5e-9999999]', '["a",1e9999999,"b"]' }) do
        local v, err = json.decode(s)
        t.eq(v, nil, s)
        t.eq(err, 'not JSON', s)
    end
    t.eq(json.decode('[1e999999]')[1], math.huge, 'a number LuaJIT reads stays a number')
    t.eq(json.encode(json.decode('[1e999999,-1e999999]')), '[null,null]', 'and is written as JSON.stringify writes it')
end

-- A tool result holding a source file is ordinary input: ASCII text with an escape on every line. The UTF-8 check of each
-- piece stops at the piece's end; one that searched to the end of the body would take 10 s on this 147 KB.
function S.decoding_ascii_with_escapes_is_linear()
    local raw = '{"messages":[{"role":"tool","content":"' .. string.rep('abcdefg\\n', 16384) .. '"}]}'
    local t0 = os.clock()
    local v, err = json.decode(raw)
    local dt = os.clock() - t0
    t.eq(err, nil)
    t.eq(#v.messages[1].content, 8 * 16384)
    t.ok(dt < 1, string.format('decoding %d bytes took %.2f s of CPU', #raw, dt))
end

-- A string value's place is kept under the object or array that holds it, not under its full path: with paths, a long
-- member name over a long array takes memory with the square of the body (1.1 GB for this 39 KB one).
function S.spans_take_memory_in_proportion_to_the_body()
    local items = {}
    for i = 1, 4300 do items[i] = '""' end
    local raw = '{"model":"m","messages":[{"role":"user","content":"hi"}],"' .. string.rep('a', 26000) .. '":[' ..
                table.concat(items, ',') .. ']}'
    items = nil
    collectgarbage('collect'); collectgarbage('collect')
    local before = collectgarbage('count')
    local v, err, spans = json.decode(raw)
    collectgarbage('collect'); collectgarbage('collect')
    local held = (collectgarbage('count') - before) / 1024
    t.eq(err, nil)
    t.ok(v ~= nil and spans ~= nil)
    t.ok(held < 16, string.format('a %d-byte body holds %.0f MB after decoding', #raw, held))
end

function S.bom_and_whitespace()
    local v = json.decode('\239\187\191 \n {"a" : [ 1 , 2 ] } \r\n')
    t.eq(v.a[2], 2)
end

function S.scalars_at_top()
    t.eq(json.decode('"x"'), 'x')
    t.eq(json.decode('-1.5E2'), -150)
    t.ok(json.decode('null') == json.null)
    t.eq(json.decode('false'), false)
end

function S.spans_point_at_the_string_token()
    local raw = '{"m":[{"c":"h\195\169llo"},{"c":"x\\u00e9"}],"n":"z","a":["p","q"],"1":"r"}'
    local v, err, spans = json.decode(raw)
    t.eq(err, nil)
    local s1 = json.span(spans, v.m[1], 'c')
    t.eq(raw:sub(s1[1], s1[2]), '"h\195\169llo"')
    local s2 = json.span(spans, v.m[2], 'c')
    t.eq(raw:sub(s2[1], s2[2]), '"x\\u00e9"')
    t.eq(json.span(spans, v, 'n') ~= nil, true)
    local s3 = json.span(spans, v.a, 2)
    t.eq(raw:sub(s3[1], s3[2]), '"q"')
    t.eq(json.span(spans, v.a, '2'), nil, 'an index and a name never collide')
    t.eq(json.span(spans, v, 1), nil, 'nor a name and an index')
    t.eq(json.span(spans, v, 'm'), nil, 'only string values have spans')
    local top, _, tspans = json.decode('"x"')
    t.eq(top, 'x')
    t.eq(json.span(tspans, json.ROOT, 1), { 1, 3 }, 'a string at the top level')
end

function S.encode_escapes_and_stays_ascii()
    t.eq(json.encode('a"b\\c\n\1'), '"a\\"b\\\\c\\n\\u0001"')
    t.eq(json.encode('h\195\169'), '"h\\u00e9"')
    t.eq(json.encode('\240\159\152\128'), '"\\ud83d\\ude00"')
    t.eq(json.encode('\255x'), '"\\ufffdx"', 'bytes that are not UTF-8 are replaced')
end

function S.encode_tables()
    t.eq(json.encode(json.array({})), '[]')
    t.eq(json.encode({}), '{}')
    t.eq(json.encode({ 1, 2 }), '[1,2]')
    t.eq(json.encode({ b = 1, a = true }), '{"a":true,"b":1}', 'plain objects in key order')
    t.eq(json.encode(json.ordered({ 'z', 'a' }, { a = 1, z = 2 })), '{"z":2,"a":1}')
    t.eq(json.encode(1e300 * 1e300), 'null', 'no infinity in JSON')
    t.eq(json.encode(3), '3')
    t.eq(json.encode(-0.5), '-0.5')
end

function S.chars_and_sub_count_code_points()
    t.eq(core.chars('h\195\169llo\240\159\152\128'), 6)
    t.eq(core.chars(''), 0)
    t.eq(core.sub('h\195\169llo\240\159\152\128', 2, 3), '\195\169l')
    t.eq(core.sub('h\195\169llo\240\159\152\128', 6, 6), '\240\159\152\128')
    t.eq(core.sub('abc', 2), 'bc')
    t.eq(core.sub('abc', -2), 'bc')
    t.eq(core.sub('abc', 4), '')
end

-- Numbers as JavaScript writes them (JSON.stringify, String()): the fewest digits that read back as the same double,
-- plain from 1e-7 up to 1e21 (Lua's %.14g and %.17g write 1e-07, 0.33333333333333331 and 1e+20). The expected texts are
-- node's.
function S.numbers_are_written_as_javascript_writes_them()
    local cases = {
        { 0, '0' }, { -0.0, '0' }, { 1, '1' }, { -1.5, '-1.5' }, { 0.1, '0.1' }, { 1 / 3, '0.3333333333333333' }, { 2 / 3, '0.6666666666666666' },
        { 1e-7, '1e-7' }, { 1.5e-7, '1.5e-7' }, { 0.000001, '0.000001' }, { 1e20, '100000000000000000000' }, { 1e21, '1e+21' },
        { 123456789012345680000, '123456789012345680000' }, { 2 ^ 53, '9007199254740992' }, { 2 ^ 53 + 2, '9007199254740994' },
        { 2 ^ 60, '1152921504606847000' }, { 1.7976931348623157e308, '1.7976931348623157e+308' }, { 5e-324, '5e-324' },
        { 4111111111111111, '4111111111111111' }, { 100, '100' }, { 1e100, '1e+100' }, { 0.1 + 0.2, '0.30000000000000004' },
        { 123.456, '123.456' }, { -1e-10, '-1e-10' }, { 9.999999999999999e20, '999999999999999900000' }, { 12345678.9, '12345678.9' },
    }
    for _, c in ipairs(cases) do t.eq(json.encode(c[1]), c[2], c[2]) end
    t.eq(json.encode(0 / 0), 'null')
    t.eq(json.encode(-1 / 0), 'null')
end

-- LuaJIT reads a number with a large exponent slowly (about 35 microseconds near 1e-300), so the shortest digits of a
-- number far from 1 are found from its own digits, and a candidate is read back only near a tie: reading every candidate
-- back takes 1.5 ms for one subnormal. The texts are node's.
function S.numbers_far_from_one_are_written_in_bounded_time()
    local cases = {
        { 2.2250738585072009e-308, '2.225073858507201e-308' }, { 5e-324, '5e-324' }, { 1e-300, '1e-300' }, { 1e300, '1e+300' },
        { 1.7976931348623157e308, '1.7976931348623157e+308' }, { 2 ^ 1000, '1.0715086071862673e+301' }, { 2 ^ -1000, '9.332636185032189e-302' },
        { 1.2345678901234567e-300, '1.2345678901234568e-300' }, { 1e-310, '1e-310' }, { 2.2250738585072014e-308, '2.2250738585072014e-308' },
        { 1e23, '1e+23' }, { 1e22, '1e+22' }, { 2 ^ 70, '1.1805916207174113e+21' }, { 2 ^ 54 + 4, '18014398509481988' }, { 1.23e-18, '1.23e-18' },
        { 2 ^ -30, '9.313225746154785e-10' },
    }
    for _, c in ipairs(cases) do t.eq(json.encode(c[1]), c[2], c[2]) end
    local xs = {}
    for i = 1, 1000 do
        xs[#xs + 1] = 2.2250738585072009e-308 - i * 4.9406564584124654e-324           -- 17-digit subnormals
        xs[#xs + 1] = 1.2345678901234567e-300 * (1 + i / 1024)                       -- near 1e-300
        xs[#xs + 1] = 1.2345678901234567e300 * (1 + i / 1024)                        -- near 1e+300
        xs[#xs + 1] = 2 ^ (i % 2 == 0 and (-1022 + i % 50) or (1000 - i % 50))        -- powers of two far from 1
    end
    local t0 = os.clock()
    local text = json.encode(json.array(xs))
    local dt = os.clock() - t0
    t.ok(dt < 0.25, string.format('writing %d numbers far from 1 took %.2f s of CPU', #xs, dt))
    -- each text reads back as the same number (read one by one: a body may hold at most 1,000 numbers past 1e+-30)
    local i = 0
    for tok in text:sub(2, -2):gmatch('[^,]+') do
        i = i + 1
        t.eq(tonumber(tok), xs[i], 'reads back: ' .. tok)
    end
    t.eq(i, #xs)
end

-- LuaJIT's tonumber reads a number in about a microsecond up to 1e+-30, but takes 30 to 50 microseconds past 1e+-300
-- and up to 200 with 800 digits, and the decoder reads every number in a body, wherever it sits: 1 MB of 1e300 would take
-- 8 s of CPU. A body may hold at most 1,000 numbers past 1e+-30 ('too complex'); numbers nearer 1 (log probabilities,
-- prices, ids) and zeros are not counted.
function S.numbers_far_from_one_are_bounded()
    for _, tok in ipairs({ '1e300', '1e-300', '-2.2250738585072009e-308', '1E+31', '-0.00123e-28', '1e0000000300', '1' .. string.rep('0', 300),
                           '0.' .. string.rep('0', 300) .. '1', '1.' .. string.rep('3', 799) .. 'e-300' }) do
        local n = math.floor(1048576 / (#tok + 1))
        local raw = '{"x":[' .. string.rep(tok .. ',', n - 1) .. tok .. ']}'
        local name = #tok > 24 and (tok:sub(1, 12) .. '... (' .. #tok .. ' characters)') or tok
        collectgarbage('collect')
        local t0 = os.clock()
        local _, err = json.decode(raw)
        local dt = os.clock() - t0
        t.eq(err, 'too complex', name)
        t.ok(dt < 0.4, string.format('1 MB of %s took %.2f s of CPU', name, dt))
    end
    t.eq(#json.decode('[' .. string.rep('1e300,', 999) .. '1e300]'), 1000, 'a thousand are read')
    t.eq(select(2, json.decode('[' .. string.rep('1e-31,', 1000) .. '1e-31]')), 'too complex', 'one more is too many')
    local near = { '-1.2345e-05', '1e30', '1e-30', '-1e+30', '0.' .. string.rep('0', 29) .. '1', '1' .. string.rep('0', 30), '123.4e28',
                   '0.012e-28', '0', '-0.0', '0e-400', '0.000e300', '4111111111111111', '0.5' }
    local list = {}
    for i = 1, 3000 do list[i] = near[i % #near + 1] end
    local v, err = json.decode('[' .. table.concat(list, ',') .. ']')
    t.eq(err, nil, 'numbers up to 1e+-30, and zeros, are not counted')
    t.eq(#v, 3000)
    t.eq(v[1], 1e30)
    t.eq(v[2], 1e-30)
end

-- Object members in JavaScript's order: names that are array indexes (up to 4294967294, no leading zero) first, in
-- numeric order, then the rest as read.
function S.index_names_come_first_as_javascript_orders_them()
    local v = json.decode('{"z":1e20,"y":0.3333333333333333,"x":1e-7,"2":2,"1":3,"10":4,"01":5,"-1":6,"w":-0.0,"4294967295":7,"4294967294":8}')
    t.eq(json.encode_text(v), '{"1":3,"2":2,"10":4,"4294967294":8,"z":100000000000000000000,"y":0.3333333333333333,"x":1e-7,"01":5,"-1":6,"w":0,"4294967295":7}')
end

-- Every value a body holds takes memory of its own, about 300 bytes for an empty object, so a body may hold at most
-- 100,000 values ('too many values').
function S.a_body_may_hold_at_most_100000_values()
    t.eq(#json.decode('[' .. string.rep('1,', 99998) .. '1]'), 99999, 'the list and 99,999 numbers: 100,000 values')
    for _, unit in ipairs({ '1', '{}', '[]', '""', 'true', 'null' }) do
        local v, err = json.decode('[' .. string.rep(unit .. ',', 99999) .. unit .. ']')
        t.ok(v == nil, unit)
        t.eq(err, 'too many values', unit)
    end
    local v, err = json.decode('{"a":[' .. string.rep('{"b":"c"},', 49999) .. '{"b":"c"}]}')
    t.ok(v == nil)
    t.eq(err, 'too many values', 'values inside objects count too')
end

return S
