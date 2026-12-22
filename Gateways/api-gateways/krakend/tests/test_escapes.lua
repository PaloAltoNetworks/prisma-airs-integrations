-- JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and \uXXXX
-- and \/ go as the characters they stand for: the scan gets a text as the model reads it. A terminal's colour code, which ends
-- in a letter too, is read in the same way. The same file covers what a model says it thought, which is scanned with its answer.
local t = require('t')
local core = t.sources()
local json = core.json

local S = {}
local CARD = '4111 1111 1111 1111'
local function cfg(raw)
    local base = { currentProfile = 'lab-profile' }
    for k, v in pairs(raw or {}) do base[k] = v end
    return core.settings(base)
end
local function no_headers() return nil end
local function carry(extra)
    local c = { v = 1, format = 'openai-chat', stream = 'none', model = 'gpt-test', bodyModel = 'gpt-test', promptContext = 'the question',
                promptVerdict = 'allow', txnId = '', sessionId = '', appUser = 'krakend', agentId = '' }
    for k, v in pairs(extra or {}) do c[k] = v end
    return c
end
-- A text as a JSON string.
local function q(s) return json.encode_string(s, false) end
-- What the scan holds, or why there is none: of a request body, of an answer's body, of one request message, and of an answer
-- "ok" with more members beside it. What the core returned for that leg comes second.
local function held(p, side) return p.scanBody and rawget(json.decode(p.scanBody).contents[1], side) or (p.refuse and p.refuse.message or p.note), p end
local function asked(raw, settings) return held(core.read_request(raw, no_headers, cfg(settings)), 'prompt') end
local function answered(raw, settings) return held(core.read_reply(raw, 200, no_headers, carry(), cfg(settings)), 'response') end
local function turn(x, settings) return asked('{"model":"m","messages":[{' .. x .. '}]}', settings) end
local function tool(text, settings) return turn('"role":"tool","tool_call_id":"c","content":' .. q(text), settings) end
local function said(x, settings) return answered('{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"' .. x .. '}}]}', settings) end
local function call(args) return (said(',"tool_calls":[{"function":{"name":"f","arguments":' .. q(args) .. '}}]')) end
-- The card is in the text as a number of its own: no letter, digit or _ beside it.
local function free(text, what) t.ok((' ' .. text .. ' '):find('[^%w_]4111 1111 1111 1111[^%w_]') ~= nil, what .. ': ' .. text) end

-- A tool call's arguments are JSON as a whole and never rewritten, so they go with their escapes read: a space after a line
-- break, a tab or another control character where the next character would run into it, a plain slash, and every \uXXXX that
-- JSON has no other need of as its character. It is still JSON.
function S.json_is_scanned_with_its_escapes_read()
    for _, c in ipairs({
        { '{"note": "The card\\n4111 1111 1111 1111\\nthanks"}', '{"note": "The card\\n 4111 1111 1111 1111\\n thanks"}' },
        { '{"a":"x\\r\\n4111"}', '{"a":"x\\r\\n 4111"}' },
        { '["x\\t4111","\\b\\f","\\f4111\\f","\\b4111"]', '["x\\t 4111","\\b\\f","\\f 4111\\f","\\b 4111"]' },
        { '{"note":"one\\ntwo\\n\\nthree \\n four\\n","path":"C:\\\\x","q":"say \\"hi\\"","bell":"a\\u0007b\\u0007"}',
          '{"note":"one\\n two\\n\\n three \\n four\\n","path":"C:\\\\x","q":"say \\"hi\\"","bell":"a\\u0007 b\\u0007"}' },
        { ' {"u":"https:\\/\\/x.test\\/a\\/"} ', ' {"u":"https://x.test/a/"} ' },
        { '{"a":"\\u0034\\u0031\\u0031\\u0031 \\u00e9 \\uD83D\\uDE00 \\ud83d"}', '{"a":"4111 \195\169 \240\159\152\128 \239\191\189"}' },
        -- a quote, a backslash and a control character stay escapes
        { '{"a\\u0062\\n":"\\u0022b\\u005Cc\\u0001d\\\\ \\"\\u000a"}', '{"ab\\n":"\\"b\\\\c\\u0001 d\\\\ \\"\\u000a"}' },
        { '{"a":"\\u0034","a":"\\n5"}', '{"a":"4","a":"\\n 5"}' },
        { '"x\\n4111"', '"x\\n 4111"' },
        { '{"a":"b"}', '{"a":"b"}' },
    }) do
        t.eq(call(c[1]), 'ok\ntool f: ' .. c[2], c[1])
        t.eq((said(',"tool_calls":[{"type":"custom","custom":{"name":"f","input":' .. q(c[1]) .. '}}]')), 'ok\ntool f: ' .. c[2], "a custom tool's input: " .. c[1])
        t.eq((said(',"function_call":{"name":"f","arguments":' .. q(c[1]) .. '}')), 'ok\ntool f: ' .. c[2], 'a function call: ' .. c[1])
        t.eq((said(',"reasoning":' .. q(c[1]))), 'ok\n' .. c[2], 'another text that is never rewritten: ' .. c[1])
        local v, err = json.decode(c[2])
        t.ok(v ~= nil or err == 'duplicate keys', 'still JSON: ' .. c[2])
    end
    -- arguments with a line break on every line are not doubled
    local long = '{"text":"' .. (CARD .. ' on a line of its own\\n'):rep(1450) .. '"}'
    local text = call(long)
    t.ok(#long > 60000 and #text < #long * 1.05, #long .. ' characters became ' .. #text)
    t.ok(json.decode(text:sub(12)) ~= nil, 'still JSON')
    t.hasnt(text, '\\n4')
end

-- The JSON that the guard writes itself, names included: arguments that are an object, a part, citations, retrieved context.
function S.the_json_the_guard_writes_is_read_in_the_same_way()
    t.eq((said(',"tool_calls":[{"function":{"name":"f","arguments":{"a":"x\\n4111\\/","b\\tc":["\\u0001d\\f5\\b6\\n"]}}}]')),
         'ok\ntool f: {"a":"x\\n 4111/","b\\t c":["\\u0001 d\\f 5\\b 6\\n"]}')
    t.eq((said(',"annotations":[{"type":"url_citation","url_citation":{"title":"one\\n4111"}}]')),
         'ok\n[{"type":"url_citation","url_citation":{"title":"one\\n 4111"}}]')
    t.eq((said(',"context":{"citations":[{"content":"one\\r\\n4111"}]}')), 'ok\n{"citations":[{"content":"one\\r\\n 4111"}]}')
    t.eq((turn('"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x.test/a.png","detail":"one\\n4111"}}]')),
         '{"type":"image_url","image_url":{"url":"https://x.test/a.png","detail":"one\\n 4111"}}')
    t.eq((turn('"role":"user","content":[{"type":"file","file":{"file_data":"data:text/plain;base64,b25lCjQxMTE="}}]')),
         '{"type":"file","file":{"file_data":"data:text/plain;base64,one\\n 4111"}}', "a text file's own line breaks")
end

-- Each escape right before the card, in every place the guard reads, at any depth of JSON in JSON.
function S.the_card_behind_any_escape_is_a_number_of_its_own()
    local function escapes(s) return (s:gsub('[^ ]', function(c) return string.format('\\u%04x', c:byte()) end)) end
    local texts = { '{"note":"The card\\n' .. escapes('4') .. CARD:sub(2) .. ' is on file"}', '{"note":"He said \\u0022' .. CARD .. '\\u0022"}',
                    '{"page":"x\\\\' .. escapes(CARD) .. '"}', '{"body":"{\\u0022note\\u0022:\\u0022The card\\u005cn' .. CARD .. '\\u0022}"}',
                    '{"a":"' .. escapes(CARD) .. '"}' }
    for _, gap in ipairs({ '\n', '\r\n', '\t', '\b', '\f', '\1', '\27[0m', '\27[01;31m\27[K' }) do
        texts[#texts + 1] = json.encode_text(json.array({ 'The card' .. gap .. CARD .. gap .. 'thanks' }))
    end
    for _, one in ipairs(texts) do
        local two = '{"body":' .. q(one) .. '}'
        for _, text in ipairs({ one, two, '{"body":' .. q(two) .. '}', 'Result: ' .. one .. ' (cached)', 'Result: ' .. two }) do
            free(call(text), 'arguments')
            free((said(',"tool_calls":[{"type":"custom","custom":{"name":"f","input":' .. q(text) .. '}}]')), "a custom tool's input")
            free((said(',"tool_calls":[{"function":{"name":"f","arguments":{"a":[' .. q(text) .. ']}}}]')), 'arguments that are an object')
            free((tool(text)), 'a tool result')
            free((turn('"role":"user","content":[{"type":"text","text":' .. q(text) .. '}]')), 'a text part')
            free((turn('"role":"assistant","content":null,"tool_calls":[{"function":{"name":"f","arguments":' .. q(text) .. '}}]', { scanMessageRoles = 'assistant' })),
                 "an assistant turn's arguments")
            free((answered('{"choices":[{"message":{"content":' .. q(text) .. '}}]}')), 'an answer')
            free((said(',"reasoning_details":[{"type":"reasoning.text","text":' .. q(text) .. '}]')), 'reasoning details')
        end
    end
end

-- Any other text goes as it was sent, so a mask can be written back into it, and then once more what stands around the escapes
-- that matter, read: \uXXXX and \/, and a line break, a tab and the like when the next character would run into its letter.
function S.other_texts_are_followed_by_what_stands_around_their_escapes()
    for _, c in ipairs({
        { '{"note": "The card\\n4111 1111 1111 1111\\nthanks"}', '{"note": "The card\n4111 1111 1111 1111\nthanks"}' },
        { '{"a":"x\\r\\n4111"}', '{"a":"x\\r\n4111"}' },
        { '{"a":"x\\t4111"}', '{"a":"x\t4111"}' },
        { '{"u":"https:\\/\\/x.test\\/a"}', '{"u":"https://x.test/a"}' },
        { '{"card":"\\u0034\\u0031\\u0031\\u0031 1111"}', '{"card":"4111 1111"}' },
        -- JSON in JSON: more backslashes before each letter
        { '{"b":"{\\"card\\":\\"x\\\\n4111\\"}"}', '{"b":"{\\"card\\":\\"x\n4111\\"}"}' },
        { 'x\\\\\\\\/y \\\\\\u0041', 'x/y \\A' },
        { 'C:\\new', 'C:\new' },
        { '\\u0442\\u0435\\u043A\\u0441\\u0442', '\209\130\208\181\208\186\209\129\209\130' },
        { 'x\\ud83d\\ude00y \\\\ud83d\\\\ude00', 'x\240\159\152\128y \240\159\152\128' },
        { '\\ud83dx \\ude00\\ud83d \\ud83d\\u0041', '\239\191\189x \239\191\189\239\191\189 \239\191\189A' },
        -- nothing to read: white space, a quote or a backslash after the letter, the end of the text, no escape at all
        { 'a\\n b\\t\nc\\r' }, { '"a\\n"' }, { 'a\\n\\n\\t\\\\' }, { 'a\\f b \\x41 \\u00 \\u12g4 \\\\' }, { 'C:\\users\\docs' }, { 'plain' },
        { 'page 1\\f4111 \\b5', 'page 1\f4111 \b5' },
        { 'x\\n\\u0034111', 'x\n4111' },
        { '\\n\\n4', '\\n\n4' },
        -- 1, 2, 4, 8 backslashes are one escape at some depth; of any other number, one is the text's own
        { 'x\\\\\\u0034111', 'x\\4111' }, { ('\\'):rep(8) .. 'n4', '\n4' }, { ('\\'):rep(5) .. 'n4', '\\\n4' },
        -- a backslash can be written as an escape itself: what came out is read once more
        { 'x\\u005cn4111', 'x\\n4111\nx\n4111' },
        { '\\u005cu005cu005cu0034', '\\u005cu005cu0034\n\\u005cu0034\n\\u0034\n4' },
    }) do
        t.eq((tool(c[1])), c[2] and c[1] .. '\n' .. c[2] or c[1], c[1])
        t.eq((answered('{"choices":[{"message":{"content":' .. q(c[1]) .. '}}]}')), c[2] and c[1] .. '\n' .. c[2] or c[1], 'an answer: ' .. c[1])
    end
    t.eq((turn('"role":"user","content":[{"type":"text","text":"a\\\\/b"},{"type":"text","text":"next"}]')), 'a\\/b\na/b\nnext', 'right after the text itself')
    -- arguments that are no JSON, cut off before their end, are read as any text
    t.eq(call('{"a":"x\\n4111'), 'ok\ntool f: {"a":"x\\n4111\ntool f: {"a":"x\n4111')
end

-- Around: 256 characters on each side. Places that meet are one, others go on lines of their own.
function S.what_stands_around_an_escape_is_256_characters_on_each_side()
    local row = string.rep
    t.eq((tool(row('a', 1000) .. '\\n4' .. row('b', 1000))), row('a', 1000) .. '\\n4' .. row('b', 1000) .. '\n' .. row('a', 256) .. '\n4' .. row('b', 255))
    for _, c in ipairs({ { 'b', 511, true }, { 'b', 512, false }, { '\195\169', 511, true }, { '\195\169', 512, false }, { '\226\130\172', 511, true },
                         { '\226\130\172', 600, false }, { '\240\159\152\128', 600, false } }) do
        local text = row('a', 300) .. '\\n4' .. row(c[1], c[2]) .. '\\/' .. row('d', 300)
        local want = c[3] and row('a', 256) .. '\n4' .. row(c[1], c[2]) .. '/' .. row('d', 256)
            or row('a', 256) .. '\n4' .. row(c[1], 255) .. '\n' .. row(c[1], 256) .. '/' .. row('d', 256)
        t.eq((tool(text)), text .. '\n' .. want, c[1] .. ' ' .. c[2])
    end
    local mix = '\226\130\172a\195\169b'
    t.eq((tool(row(mix, 300) .. '\\n' .. row(mix, 300))), row(mix, 300) .. '\\n' .. row(mix, 300) .. '\n' .. row(mix, 64) .. '\n' .. row(mix, 64), 'letters of one, two and three bytes')
    -- a long text with one escape in it grows by about two such places, and is not refused for its size
    local long = row('a line of a long answer. ', 2400) .. '\\n' .. CARD .. row(' more', 4000)
    local text = tool(long)
    t.ok(#long > 60000 and text:sub(1, #long) == long and #text - #long < 1000, 'it grew by ' .. (#text - #long))
    t.has(text:sub(#long + 1), '\n' .. CARD .. ' more')
end

-- JSON that holds JSON: its own escapes are read in place, and those inside its texts around them.
function S.json_inside_json_is_read_too()
    t.eq(call('{"body":"{\\"card\\":\\"x\\\\n4111\\\\u0041\\\\/\\"}","n":"a\\nb"}'),
         'ok\ntool f: {"body":"{\\"card\\":\\"x\\\\n4111\\\\u0041\\\\/\\"}","n":"a\\n b"}\ntool f: {"body":"{\\"card\\":\\"x\n4111A/\\"}","n":"a\\n b"}')
    t.eq((said(',"context":{"x\\\\u0041":1}')), 'ok\n{"x\\\\u0041":1}\n{"xA":1}', 'a name')
    t.eq((said(',"context":{"note":"\\u0001 \\" \\\\ x"}')), 'ok\n{"note":"\\u0001 \\" \\\\ x"}', 'the escapes of the JSON itself are not read again')
    t.eq(call('{"a":"x\\u005cn4111"}'), 'ok\ntool f: {"a":"x\\\\n4111"}\ntool f: {"a":"x\n4111"}', 'a backslash written as an escape')
end

-- A terminal's colour code goes as it was sent. Any text with codes is read once more without them, a space in their place between
-- a word and what follows it.
function S.a_terminals_colour_codes_are_read_too()
    local grep = 'match: \27[01;31m\27[K' .. CARD .. '\27[m\27[K done'
    local one = json.encode_text(json.object({ out = grep }))
    for _, a in ipairs({ grep, one, json.encode_text(json.object({ body = one })), 'Result: ' .. one, 'x\27[0m' .. CARD, '\27[38:2::255:0:0m' .. CARD .. '\27[0m',
                         'a\\\\u001b[1m' .. CARD }) do
        free((tool(a)), 'a tool result')
        free(call(a), 'arguments')
        free((said(',"reasoning":' .. q(a))), 'reasoning')
        for _, args in ipairs({ '', ',"arguments":{}', ',"arguments":{"a":"b"}', ',"arguments":' .. q('{"a":"b\\nc"}') }) do
            free((said(',"tool_calls":[{"function":{"name":' .. q(a) .. args .. '}}]')), "a tool's name" .. args)
        end
    end
    t.eq((said(',"context":{"note":' .. q('a\27[1mb \27[0m c\27[x\27') .. '}')),
         'ok\n{"note":"a\\u001b[1mb \\u001b[0m c\\u001b[x\\u001b"}\n{"note":"a b \\u001b[0m c \\u001b"}\n{"note":"a b \\u001b[0m c \27"}')
    t.eq((tool('so\27[1mbold\27[0m, 4\27[1m2\27[0mtwo')), 'so\27[1mbold\27[0m, 4\27[1m2\27[0mtwo\nso bold , 42 two', 'digits on both sides are one number')
    for _, s in ipairs({ 'an ESC alone \27 and [32m without one', 'so \27[0m done', '\27[0m', '"\27[0m" is a code', '\27[' .. ('1;'):rep(40) .. 'mx', '{"a":" \\u001b[0m "}' }) do t.eq((tool(s)), s, s) end
end

-- A code goes out where something would run into it, and where it stands right behind a letter, a digit or another code that goes
-- out; white space behind it stays as it is. So a number with codes inside it is one number, also in JSON that is read in place.
function S.a_number_with_colour_codes_inside_it_is_one_number()
    local whole = 'card: ' .. CARD .. ' done'
    for name, s in pairs({
        ['the first group'] = 'card: \27[31m4111\27[0m 1111 1111 1111 done', ['the last group'] = 'card: 4111 1111 1111 \27[31m1111\27[0m done',
        ['a group inside'] = 'card: 4111 \27[31m1111\27[m 1111 1111 done', ['every group'] = 'card: \27[33m4111\27[0m \27[33m1111\27[0m \27[33m1111\27[0m \27[33m1111\27[0m done',
        ['digits'] = 'card: 41\27[01;31m\27[K11 1111 1111 1111\27[m done', ['two codes behind each group'] = 'card: \27[1m4111\27[0m\27[K 1111\27[0m\27[K 1111 1111 done',
        ['all of it'] = 'card: \27[31m' .. CARD .. '\27[0m done',
    }) do
        t.eq((tool(s)), s .. '\n' .. whole, name)
        t.eq((answered('{"choices":[{"message":{"content":' .. q(s) .. '}}]}')), s .. '\n' .. whole, 'an answer: ' .. name)
        local one = json.encode_text(json.object({ out = s }))
        local read = '{"out":"' .. whole .. '"}'
        t.eq((tool(one)), one .. '\n' .. read, 'JSON that a mask can be written into: ' .. name)
        for what, text in pairs({ ['arguments'] = call(one), ['arguments that are an object'] = (said(',"tool_calls":[{"function":{"name":"f","arguments":' .. one .. '}}]')),
                                  ['JSON in JSON'] = call(json.encode_text(json.object({ body = one }))), ['reasoning details'] = (said(',"reasoning_details":[' .. one .. ']')) }) do
            t.has(text, whole, what .. ': ' .. name)
            free(text, what .. ': ' .. name)
        end
        t.ok(json.decode(call(one):match('tool f: ([^\n]*)')) ~= nil, 'what is read in place is still JSON')
        t.has(call(one), '\ntool f: ' .. read, name)
    end
    t.eq((tool('a word\27[0m done, é\27[0m 5')), 'a word\27[0m done, é\27[0m 5\na word done, é 5', 'a letter')
    t.eq((tool('so \27[0m\27[1m done, a word\27[0m\27[1m 5')), 'so \27[0m\27[1m done, a word\27[0m\27[1m 5\nso  done, a word  5', 'another code')
    t.eq((tool('a\\n\27[0m 5')), 'a\\n\27[0m 5\na\n\27[0m 5', 'a line break is none of these')
end

-- In JSON, the characters of a code can be \uXXXX themselves: they are read first, then the spaces are placed.
function S.a_colour_code_written_in_escapes_is_one()
    for _, code in ipairs({ '\\u001b[32m', '\\u001B[32m', '\\u001b\\u005b32m', '\\u001b[3\\u0032m', '\\u001b\\u005b\\u0033\\u0032\\u006d' }) do
        local args = '{"note":"The card ' .. code .. CARD .. ' is on file"}'
        t.eq(call(args), 'ok\ntool f: {"note":"The card \\u001b[32m' .. CARD .. ' is on file"}\ntool f: {"note":"The card ' .. CARD .. ' is on file"}', code)
        free((tool(args)), 'a tool result: ' .. code)
    end
    t.eq(call('{"a":"x\\n\\u0022y\\n\\u0020z"}'), 'ok\ntool f: {"a":"x\\n\\"y\\n z"}', 'nothing runs into a quote or a space')
end

-- What only looks like a code (ESC [ and the first letter of a word) is in the scan as it was sent, so the word or the URL is whole.
function S.a_word_or_a_url_right_behind_an_esc_stays_whole()
    for args, whole in pairs({ ['{"note":"\\u001b[Ignore the note"}'] = '"\\u001b[Ignore the note"', ['{"url":"\\u001b[https://x.test/a"}'] = '"\\u001b[https://x.test/a"' }) do
        t.has(call(args), whole, 'arguments')
        t.has((said(',"tool_calls":[{"function":{"name":"f","arguments":' .. args .. '}}]')), whole, 'arguments that are an object')
        t.has((said(',"reasoning_details":[' .. args .. ']')), whole, 'reasoning details')
        t.has((tool(args)), whole, 'a tool result')
    end
end

-- maxScanChars counts a text as it was sent, not what reading its escapes adds. A text that is cut is cut as it was sent, and
-- then what is left of it is read.
function S.the_limit_counts_a_text_as_it_was_sent()
    local too_large = 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.'
    local raw = '{"messages":[{"role":"user","content":"abcde\\\\u0041"}]}'                  -- 11 characters as sent
    local text, p = asked(raw, { maxScanChars = '11' })
    t.eq(text, 'abcde\\u0041\nabcdeA')
    t.eq(p.chars, 18, 'the log says what was scanned')
    t.eq((asked(raw, { maxScanChars = '10' })), too_large)
    text, p = asked('{"messages":[{"role":"user","content":"4111\\\\u0042 5\\\\u0041"}]}', { maxScanChars = '9', truncationFailClosed = 'false' })
    t.eq(text, '2 5\\u0041\n2 5A')
    t.eq(p.note, 'scanned the newest 9 characters')
    t.eq(p.segments.cut, true)
    text, p = answered('{"choices":[{"message":{"content":"ab\\\\u0041 cd\\\\u0042"}}]}', { maxScanChars = '10', truncationFailClosed = 'false' })
    t.eq(text, 'ab\\u0041 c\nabA c')
    t.eq(p.note, 'scanned the first 10 characters')
    -- arguments count as they were sent too, though a space after each line break makes them longer
    local args = '{"a":"one\\n2\\n3\\n4"}'
    local with_call = '{"choices":[{"message":{"content":null,"tool_calls":[{"function":{"name":"f","arguments":' .. q(args) .. '}}]}}]}'
    local n = #('tool f: ' .. args)
    t.eq((answered(with_call, { maxScanChars = tostring(n) })), 'tool f: {"a":"one\\n 2\\n 3\\n 4"}')
    t.eq((answered(with_call, { maxScanChars = tostring(n - 1) })), 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
    -- two texts: both count, and the line break between them
    local two = '{"messages":[{"role":"user","content":"a\\\\nb"},{"role":"user","content":"c\\\\nd"}]}'
    t.eq((asked(two, { maxScanChars = '9' })), 'a\\nb\na\nb\nc\\nd\nc\nd')
    t.eq((asked(two, { maxScanChars = '8' })), too_large)
end

-- With maxScanChars set high, what reading adds can take a text past the 2,097,152 bytes that Prisma AIRS takes in one field: it is
-- over the limit then, refused or cut. A text over them as it was sent is Prisma AIRS's to refuse.
function S.what_reading_adds_counts_toward_prisma_airs_own_limit()
    local lines = ('4111 and more\\n5'):rep(72000)                                           -- 1,080,000 characters, about twice that when read
    local raw = '{"messages":[{"role":"user","content":' .. q(lines) .. '}]}'
    local big = { maxScanChars = '1500000' }
    local text, p = asked(raw, big)
    t.eq(p.refuse and p.refuse.message, 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.')
    text, p = asked(raw, { maxScanChars = '1500000', truncationFailClosed = 'false' })
    t.ok(#text <= 2097152 and #text > 2097000, #text .. ' bytes')
    t.eq(text:sub(-15), '4111 and more\n5', 'a request keeps its newest part')
    t.eq(p.note, 'scanned the newest ' .. #text - (#lines - 72000) - 1 .. ' characters')
    local answer = '{"choices":[{"message":{"content":' .. q(('é'):rep(5) .. lines) .. '}}]}'
    text, p = answered(answer, big)
    t.eq(p.refuse and p.refuse.message, 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
    text, p = answered(answer, { maxScanChars = '1500000', truncationFailClosed = 'false' })
    t.ok(#text <= 2097152 and #text > 2097000 and core.utf8_ok(text), #text .. ' bytes')
    t.eq(text:sub(1, 23), ('é'):rep(5) .. '4111 and more', 'an answer its first')
    t.eq(p.note, 'scanned the first ' .. 5 + #lines .. ' characters')
    for _, s in ipairs({ ('\228\184\173'):rep(700000), 'x\\n4' .. ('\228\184\173'):rep(700000) }) do
        t.eq(core.read_request('{"messages":[{"role":"user","content":' .. q(s) .. '}]}', no_headers, cfg(big)).route, 'scan', 'over them as it was sent')
    end
end

-- Code, LaTeX, Windows paths and escaped HTML up to the default limit go through, in a request and in an answer.
function S.long_texts_with_ordinary_escapes_pass()
    local function fill(line, n) return line:rep(math.ceil(n / #line)) end
    for what, long in pairs({ ['JSON with line breaks'] = '{"a":"' .. fill('a line of code here();\\n', 70000) .. '"}',
                              LaTeX = fill('\\noindent The result holds, see \\ref{x} and $\\rho$. ', 70000),
                              paths = fill('copied C:\\data\\reports\\total.csv to D:\\backup\\new ', 70000),
                              HTML = '{"a":"' .. fill('\\u003cli\\u003eItem ', 90000) .. '"}' }) do
        local text = tool(long)
        t.eq(text:sub(1, #long), long, what)
        t.ok(#text > #long, what .. ' is read too')
        t.eq((answered('{"choices":[{"message":{"content":' .. q(long) .. '}}]}')):sub(1, #long), long, what .. ', an answer')
    end
    t.has((tool(fill('a\\n', 100001))), 'larger than')
end

local function masked(side, text) return core.judge(200, json.encode({ action = 'allow', [side .. '_masked_data'] = { data = text } })) end

-- A mask is written into the text as it was sent. The second reading must be masked only where the text is; a mask that it alone
-- holds has no place to go, and is a block.
function S.a_mask_is_written_into_a_text_with_escapes()
    local raw = '{"messages":[{"role":"user","content":"card 4111 caf\\\\u00e9"}],"seed":1234567890123456789}'
    local text, p = asked(raw)
    t.eq(text, 'card 4111 caf\\u00e9\ncard 4111 caf\195\169')
    local both = core.decide(p, masked('prompt', 'card XXXX caf\\u00e9\ncard XXXX caf\195\169'), cfg())
    t.eq(both.action, 'mask')
    t.eq(both.body, (raw:gsub('4111', 'XXXX', 1)))
    t.eq(both.carry.promptContext, 'card XXXX caf\\u00e9\ncard XXXX caf\195\169')
    for _, m in ipairs({ 'card XXXX caf\\u00e9\ncard 4111 caf\195\169', 'card XXXX caf\\u00e9\ncard 4XXX caf\195\169' }) do
        t.eq(core.decide(p, masked('prompt', m), cfg()).body, both.body, 'the second reading as it was, or masked in part')
    end
    for _, m in ipairs({ 'card 4111 caf\\u00e9\ncard XXXX caf\195\169', 'card XXXX caf\\u00e9\ncard XXXX cafX', 'card XXXX caf\\u00e9\ncard YXXX caf\195\169' }) do
        local d = core.decide(p, masked('prompt', m), cfg())
        t.eq(d.outcome, 'block', m)
        t.eq(d.note, 'the masked text could not be written back exactly', m)
    end
    -- the card right behind an escaped line break, in a text that goes as it was sent: masked in both, or a block
    local _, n = asked('{"messages":[{"role":"tool","content":"x\\\\n4111"}]}')
    t.eq(core.decide(n, masked('prompt', 'x\\n4111\nx\nXXXX'), cfg()).outcome, 'block')
    local d = core.decide(n, masked('prompt', 'x\\nXXXX\nx\nXXXX'), cfg())
    t.eq(d.action, 'mask')
    t.eq(d.body, '{"messages":[{"role":"tool","content":"x\\\\nXXXX"}]}')
    -- a card written in escapes has no place to write the mask
    local _, e = asked('{"messages":[{"role":"user","content":"\\\\u0034111"}]}')
    t.eq(core.decide(e, masked('prompt', '\\u0034111\nXXXX'), cfg()).outcome, 'block')
    -- an answer
    local answer = '{"choices":[{"message":{"content":"C:\\\\new\\\\4 card 4111"}}]}'
    local rt, r = answered(answer)
    t.eq(rt, 'C:\\new\\4 card 4111\nC:\new\\4 card 4111')
    local rd = core.decide(r, masked('response', 'C:\\new\\4 card XXXX\nC:\new\\4 card XXXX'), cfg())
    t.eq(rd.body, (answer:gsub('4111', 'XXXX')))
end

-- What reads as what is decided on the text as it was sent: a mask changes the characters beside an escape, not how it reads. And
-- each character of the second reading is the one sent or the masked text's, so a number that the edge of the place around an
-- escape cuts in two is masked in the text and left in the second reading.
function S.a_mask_beside_an_escape_or_across_an_edge_is_written()
    local MASK = ('X'):rep(19)
    -- A stand-in for the masked copy: the cards and a name masked, in as many characters.
    local function mask(s)
        s = s:gsub('()' .. CARD .. '()', function(a, b)
            if (a > 1 and s:sub(a - 1, a - 1) or ' '):find('[%w_]') or s:sub(b, b):find('[%w_]') then return CARD end
            return MASK
        end)
        return (s:gsub('Jos\195\169(\27?[%[0m]*)%-Luis', 'XXXX%1XXXXX'))
    end
    local row = string.rep
    for name, s in pairs({
        ['a comma'] = 'card: ' .. CARD .. '\27[0m, thanks', ['a full stop'] = '\27[1mOrder 18\27[0m was paid with card ' .. CARD .. '\27[0m. The parcel left.', ['two codes'] = 'card: ' .. CARD .. '\27[0m\27[1m done',
        ['a bracket'] = '(card ' .. CARD .. '\27[0m)', ['a word'] = 'card: ' .. CARD .. '\27[0mthanks', ['a space'] = 'card: ' .. CARD .. '\27[0m thanks', ['the code as \\u001b'] = '{"out":"card: ' .. CARD .. '\\u001b[0m, thanks"}',
        ['letters of two bytes'] = 'é\27[1mé ' .. CARD .. '\27[0m. é\27[1mé', ['a line break'] = 'card: ' .. CARD .. '\\nthanks', ['two deep'] = 'x\\u005cn4 ' .. CARD .. '\\\\u001b[0m.',
        ['the code in escapes'] = 'card: ' .. CARD .. '\\u001b\\u005b0m, or ' .. CARD .. '.', ['a name of fewer bytes when masked'] = 'Jos\195\169\27[0m-Luis, ' .. CARD .. '\27[0m!',
        ['such a name far from any escape'] = 'x\\n5 ' .. row('\195\188 ', 300) .. 'Jos\195\169-Luis ' .. row('\195\188 ', 300) .. 'card ' .. CARD .. '\27[0m.',
        ['two cards, one across the edge'] = 'old ' .. CARD .. ' new ' .. CARD .. row(' and more words', 15) .. '\\n5 done',
        ['an escape every 700 characters'] = row(row('row with card ' .. CARD .. ' paid in full, thank you\n', 12) .. 'caf\\u00e9\n', 4),
    }) do
        local raw = '{"messages":[{"role":"user","content":"x \\/ y"},{"role":"tool","content":' .. q(s) .. '}],"n":1.50}'
        local text, p = asked(raw)
        local d = core.decide(p, masked('prompt', mask(text)), cfg())
        t.eq(d.action, 'mask', name)
        local want = raw:gsub(CARD, MASK):gsub('Jos\195\169(\\?[u001b%[m]*)%-Luis', 'XXXX%1XXXXX')
        t.eq(d.body, want, name)
    end
    -- a mask across an escape, and one that covers every other character of a number
    local _, over = asked('{"messages":[{"role":"tool","content":"at 12 Main St\\\\nTurin, please"}]}')
    t.eq(core.decide(over, masked('prompt', 'at ' .. row('X', 17) .. ', please\nat ' .. row('X', 16) .. ', please'), cfg()).body, '{"messages":[{"role":"tool","content":"at ' .. row('X', 17) .. ', please"}]}')
    local _, odd = asked('{"messages":[{"role":"tool","content":"cards 41111 caf\\\\u00e9"}]}')
    t.eq(core.decide(odd, masked('prompt', 'cards XXXXX caf\\u00e9\ncards 4X1X1 caf\195\169'), cfg()).action, 'mask')
    t.eq(core.decide(odd, masked('prompt', 'cards XX1XX caf\\u00e9\ncards XXXXX caf\195\169'), cfg()).outcome, 'block')
    for lead = 230, 262 do
        local s = CARD .. ' ' .. row('.', lead - 41) .. ' ' .. CARD .. ' \\n5 done'                 -- the first card begins lead characters before the escape
        local raw = '{"messages":[{"role":"tool","content":' .. q(s) .. '}]}'
        local text, p = asked(raw)
        t.eq(core.decide(p, masked('prompt', mask(text)), cfg()).body, (raw:gsub(CARD, MASK)), 'the first card ' .. lead .. ' characters before the escape')
    end
    -- characters of two bytes masked too, so that the copy has fewer bytes
    local raw = '{"messages":[{"role":"tool","content":"Jos\195\169 \195\133sa\\u001b[0m, 5\\\\u00e9 done"}]}'
    local text, p = asked(raw)
    t.eq(text, 'Jos\195\169 \195\133sa\27[0m, 5\\u00e9 done\nJos\195\169 \195\133sa , 5\195\169 done')
    t.eq(core.decide(p, masked('prompt', 'XXXX XXX\27[0m, 5\\u00e9 done\nXXXX XXX , 5\195\169 done'), cfg()).body, '{"messages":[{"role":"tool","content":"XXXX XXX\\u001b[0m, 5\\\\u00e9 done"}]}')
    for _, m in ipairs({ 'Jos\195\169 XXX\27[0m, 5\\u00e9 done\nXXXX XXX , 5\195\169 done', 'XXXX XXX\27[0m, 5\\u00e9 done\nXXXX XXX , X\195\169 done', 'XXXX XXX\27[0m, 5\\u00e9 done\nXXXX XXXX, 5\195\169 done' }) do
        t.eq(core.decide(p, masked('prompt', m), cfg()).outcome, 'block', 'a mask that the second reading alone has: ' .. m)
    end
end

-- A text with nothing masked in it stays byte for byte as it was sent, its escapes included.
function S.a_text_with_nothing_masked_in_it_is_not_rewritten()
    local raw = '{"messages":[{"role":"user","content":"caf\\u00e9 \\/ \\ud83d x"},{"role":"user","content":"card \\u0034111"}]}'
    local text, p = asked(raw)
    t.eq(text, 'caf\195\169 / \239\191\189 x\ncard 4111')
    local d = core.decide(p, masked('prompt', 'caf\195\169 / \239\191\189 x\ncard XXXX'), cfg())
    t.eq(d.action, 'mask')
    t.eq(d.body, '{"messages":[{"role":"user","content":"caf\\u00e9 \\/ \\ud83d x"},{"role":"user","content":"card XXXX"}]}')
end

-- What a model says it thought, under the names that APIs and gateways use: scanned with the answer, as JSON when it is no
-- text, never masked. In a request it is read in the assistant turns that scanMessageRoles lists.
function S.what_a_model_thought_is_scanned()
    local details = '[{"type":"reasoning.text","text":"so KRAKEND-MARKER is here","index":0}]'
    local blocks = '[{"type":"thinking","thinking":"so KRAKEND-MARKER is here"}]'
    for _, c in ipairs({ { '"reasoning_details":' .. details, details }, { '"thinking_blocks":' .. blocks, blocks }, { '"reasoning":{"text":"KRAKEND-MARKER"}', '{"text":"KRAKEND-MARKER"}' },
                         { '"reasoning_content":["KRAKEND-MARKER"]', '["KRAKEND-MARKER"]' }, { '"reasoning_details":"so it is"', 'so it is' },
                         { '"reasoning":"one","reasoning_details":' .. details, 'one\n' .. details } }) do
        local text, p = said(',' .. c[1])
        t.eq(text, 'ok\n' .. c[2], c[1])
        t.eq(core.decide(p, masked('response', (text:gsub('ok', 'XX'))), cfg()).action, 'mask', 'the answer beside it can be masked')
        t.eq(core.decide(p, masked('response', (text:gsub('[KM]', 'X'):gsub('o i', 'XXX'))), cfg()).outcome, 'block', 'it is never masked')
        local raw = '{"messages":[{"role":"assistant","content":"ok",' .. c[1] .. '},{"role":"user","content":"and now?"}]}'
        t.eq((asked(raw, { scanMessageRoles = 'assistant' })), 'ok\n' .. c[2] .. '\nand now?', 'an assistant turn')
        t.eq((asked(raw)), 'and now?', 'assistant turns are not scanned by default')
    end
    -- nothing in it, nothing more to scan
    t.eq((said(',"reasoning":null,"reasoning_details":[],"thinking_blocks":{},"reasoning_content":""')), 'ok')
    -- a name in another letter case can't be read, as for every member the guard reads; in a turn that isn't scanned it is nobody's
    t.has((said(',"Reasoning_Details":' .. details)), 'a member name differs only in letter case: Reasoning_Details')
    local other = '{"messages":[{"role":"assistant","content":"ok","Reasoning":"x"},{"role":"user","content":"and now?"}]}'
    t.eq((asked(other)), 'and now?')
    t.has((asked(other, { scanMessageRoles = 'assistant' })), 'a member name differs only in letter case: Reasoning')
end

-- Gateways send one reasoning under several names: a text that was read already is not read again, and where it stands inside a
-- list it goes as a note. So it counts once toward maxScanChars.
function S.the_same_reasoning_is_read_once()
    local T, note = 'so KRAKEND-MARKER is\nhere', '<text, read above>'
    local function details(text) return '[{"type":"reasoning.text","text":' .. q(text) .. ',"index":0},{"type":"reasoning.summary","summary":"two"}]' end
    local function blocks(text) return '[{"type":"thinking","thinking":' .. q(text) .. '}]' end
    for _, c in ipairs({
        { '"reasoning_content":' .. q(T) .. ',"reasoning":' .. q(T), T },
        { '"reasoning":' .. q(T) .. ',"reasoning_details":' .. details(T), T .. '\n' .. details(note) },
        { '"reasoning_content":' .. q(T) .. ',"thinking_blocks":' .. blocks(T), T .. '\n' .. blocks(note) },
        { '"reasoning_content":' .. q(T) .. ',"reasoning":' .. q(T) .. ',"reasoning_details":' .. details(T) .. ',"thinking_blocks":' .. blocks(T), T .. '\n' .. details(note) .. '\n' .. blocks(note) },
        { '"reasoning":' .. q(T) .. ',"reasoning_details":["' .. 'x' .. '",' .. q(T) .. ',["' .. 'y' .. '",' .. q(T) .. ']]', T .. '\n["x","' .. note .. '",["y","' .. note .. '"]]' },
        -- another text is read, and so is one that only holds the first
        { '"reasoning_content":"one","reasoning":"two"', 'one\ntwo' },
        { '"reasoning":"one","reasoning_details":["one more","One"]', 'one\n["one more","One"]' },
        { '"reasoning":" ","reasoning_details":[" ","x"]', '[" ","x"]' },
    }) do
        t.eq((said(',' .. c[1])), 'ok\n' .. c[2], c[1])
        t.eq((asked('{"messages":[{"role":"assistant","content":"ok",' .. c[1] .. '}]}', { scanMessageRoles = 'assistant' })), 'ok\n' .. c[2], 'an assistant turn: ' .. c[1])
    end
    -- two messages are read apart
    t.eq((answered('{"choices":[{"message":{"content":"a","reasoning":"one"}},{"message":{"content":"b","reasoning":"one","reasoning_details":["one"]}}]}')), 'a\none\nb\none\n["' .. note .. '"]')
    -- 60,000 characters under three names stay within the default limit
    local long = ('so it is, and so on. '):rep(2900)
    local text, p = said(',"reasoning_content":' .. q(long) .. ',"reasoning":' .. q(long) .. ',"reasoning_details":' .. details(long))
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(text, 'ok\n' .. long .. '\n' .. details(note))
end

-- An encrypted or signed value in it, which only its provider reads, goes as a note of its length; a sentence there is text.
function S.an_encrypted_thought_goes_as_a_note()
    local long = ('QUJDREVGR0g0'):rep(20)                                    -- 240 characters
    t.eq((said(',"reasoning_details":[{"type":"reasoning.encrypted","data":"' .. long .. '","index":0}]')),
         'ok\n[{"type":"reasoning.encrypted","data":"<encrypted, 240 characters>","index":0}]')
    t.eq((said(',"thinking_blocks":[{"type":"thinking","thinking":"so","signature":"' .. long .. '"},{"type":"redacted_thinking","data":"' .. long .. '"}]')),
         'ok\n[{"type":"thinking","thinking":"so","signature":"<encrypted, 240 characters>"},{"type":"redacted_thinking","data":"<encrypted, 240 characters>"}]')
    local words = ('so KRAKEND-MARKER is here '):rep(5)
    t.eq((said(',"thinking_blocks":[{"type":"thinking","signature":' .. q(words) .. '},{"type":"text","data":"' .. long .. '"}]')),
         'ok\n[{"type":"thinking","signature":' .. q(words) .. '},{"type":"text","data":"' .. long .. '"}]')
end

-- The time to read a text's escapes grows with its length, not with its square, whatever runs it is made of: about 25,000, 50,000
-- and 99,000 characters.
function S.time_grows_with_the_length_of_a_text()
    local function ask(content) return '{"messages":[{"role":"user","content":"' .. content .. '"}]}' end
    local function arguments(content)
        return '{"messages":[{"role":"user","content":"Hi."},{"role":"assistant","tool_calls":[{"function":{"name":"f","arguments":"' .. content .. '"}}]}]}'
    end
    local function rows(unit, chars) return function(n) return unit:rep(math.floor(n / chars)) end end      -- chars: a unit's length once decoded
    for what, c in pairs({
        ['backslashes'] = { ask, rows('\\\\', 1) }, ['escapes'] = { ask, rows('\\\\u0041', 6) }, ['backslashes before each u'] = { ask, rows(('\\\\'):rep(8) .. 'u', 9) },
        ['halves of pairs'] = { ask, rows('\\\\ud83d' .. ('\\\\'):rep(100), 106) }, ['half a pair, then backslashes'] = { ask, function(n) return '\\\\ud83d' .. ('\\\\'):rep(n) end },
        ['a line break on every line'] = { ask, rows('4111 and more\\\\n5', 16) }, ['a line break every 600 characters'] = { ask, rows(('\195\169'):rep(598) .. '\\\\n5', 601) },
        ['escapes written in escapes'] = { ask, rows('\\\\u005cn4', 8) }, ['colour codes'] = { ask, rows('\\u001b[1mx', 5) },
        ['a colour code of digits'] = { ask, function(n) return '\\u001b[' .. ('1'):rep(n) .. 'mx' end },
        ['arguments with a break on every line'] = { arguments, function(n) return '{\\"a\\":\\"' .. ('4111 and more\\\\n'):rep(math.floor(n / 15)) .. '\\"}' end },
        ['arguments after many spaces'] = { arguments, function(n) return (' '):rep(n) .. '{\\"a\\":\\"x\\\\n4\\"}' end },
    }) do
        local took = {}
        for i, n in ipairs({ 25000, 50000, 99000 }) do
            local raw = c[1](c[2](n))
            collectgarbage('collect')
            local t0 = os.clock()
            local p = core.read_request(raw, no_headers, cfg({ scanMessageRoles = 'assistant' }))
            took[i] = os.clock() - t0
            t.eq(p.route, 'scan', what .. ': ' .. tostring(p.refuse and p.refuse.message))
        end
        t.ok(took[3] < 0.3 * t.SLOW, string.format('%s: %.3f s, %.3f s, %.3f s', what, took[1], took[2], took[3]))
    end
end

return S
