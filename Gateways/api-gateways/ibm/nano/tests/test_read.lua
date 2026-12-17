-- Reading OpenAI-compatible chat completions, the one format these steps read, and building the scan.
local t = require('t')
local core = require('core')
local json = core.json

local S = {}
local function cfg(raw)
    local base = { currentProfile = 'test-profile' }
    for k, v in pairs(raw or {}) do base[k] = v end
    return core.settings(base)
end
local function H(h)
    local low = {}
    for k, v in pairs(h or {}) do low[k:lower()] = v end
    return function(n) return low[n:lower()] end
end
local function body(msgs, extra)
    local b = { model = 'gpt-test', messages = json.array(msgs) }
    for k, v in pairs(extra or {}) do b[k] = v end
    return json.encode(b)
end
local function scan(p) return (json.decode(p.scanBody)) end

function S.user_text_is_scanned_and_joined()
    local p = core.read_request(body({ { role = 'system', content = 'be brief' }, { role = 'user', content = 'hello' },
                                       { role = 'assistant', content = 'hi' }, { role = 'user', content = 'card 4111 1111 1111 1111' } }),
                                H({ ['Content-Type'] = 'application/json' }), cfg())
    t.eq(p.route, 'scan', p.note)
    local b = scan(p)
    t.eq(b.contents[1].prompt, 'hello\ncard 4111 1111 1111 1111')
    t.eq(b.ai_profile.profile_name, 'test-profile')
    t.eq(b.metadata.app_name, 'DataPowerNano-Gateway')
    t.eq(b.metadata.app_user, 'datapower-nano')
    t.eq(b.metadata.ai_model, 'gpt-test')
    t.eq(b.tr_id, nil)
    t.eq(b.transaction_id, nil, 'no id from the client, none sent')
    t.eq(b.session_id, nil)
    t.eq(p.promptContext, 'hello\ncard 4111 1111 1111 1111')
    t.eq(p.segments.length, core.chars('hello\ncard 4111 1111 1111 1111'))
    t.eq(#p.segments.map, 2)
end

function S.roles_from_the_setting()
    local p = core.read_request(body({ { role = 'developer', content = 'rules' }, { role = 'assistant', content = 'said' },
                                       { role = 'tool', content = 'result' }, { role = 'user', content = 'q' } }),
                                H(), cfg({ scanMessageRoles = 'system,assistant' }))
    t.eq(scan(p).contents[1].prompt, 'rules\nsaid\nresult\nq')
    local p2 = core.read_request(body({ { role = 'developer', content = 'rules' }, { role = 'tool', content = 'result' } }), H(), cfg())
    t.eq(scan(p2).contents[1].prompt, 'result', 'tool results always; system only when listed')
end

function S.parts_names_refusals_and_tool_calls()
    local msgs = {
        { role = 'user', name = 'ada', content = json.array({ { type = 'text', text = 'look' }, 'plain',
            { type = 'image_url', image_url = { url = 'https://x.test/a.png' } } }) },
        { role = 'assistant', refusal = 'no', tool_calls = json.array({ { id = 'c1', type = 'function', ['function'] = { name = 'get', arguments = '{"q":1}' } } }) },
    }
    local p = core.read_request(body(msgs), H(), cfg({ scanMessageRoles = 'assistant' }))
    local text = scan(p).contents[1].prompt
    t.eq(text, 'ada\nlook\nplain\n{"image_url":{"url":"https://x.test/a.png"},"type":"image_url"}\nno\ntool get: {"q":1}')
    local maskable = 0
    for _, m in ipairs(p.segments.map) do if m.maskable then maskable = maskable + 1 end end
    t.eq(maskable, 4, 'name, two text parts and the refusal can be masked; the image JSON and the tool call cannot')
end

function S.binary_payloads_are_left_out()
    local png = 'iVBORw0KGgo' .. string.rep('A', 300)
    local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'text', text = 'see' },
        { type = 'input_audio', input_audio = { data = png, format = 'wav' } } }) } }), H(), cfg())
    local text = scan(p).contents[1].prompt
    t.has(text, '<binary, ' .. #png .. ' characters>')
    t.hasnt(text, 'iVBOR')
    t.has(p.note, 'left out of the scan: 1 binary payload')
end

function S.text_in_a_data_uri_is_read()
    local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { file_data = 'data:text/plain;base64,QUlSU0lCTS1NQVJLRVI=' } } }) } }), H(), cfg())
    t.has(scan(p).contents[1].prompt, 'data:text/plain;base64,AIRSIBM-MARKER')
end

-- A URL parser reads ' data:...' as a data: URL (spaces and control characters before it skipped, tabs and newlines in
-- its scheme ignored), and so does the reference rule, so such a value is inline: its text is read decoded, as it is
-- without them, not as raw base64.
function S.text_in_a_data_uri_after_spaces_or_control_characters_is_read()
    local payload = 'text/plain;base64,QUlSU0lCTS1NQVJLRVIgc2VjcmV0'
    for _, v in ipairs({ 'data:', ' data:', '\tdata:', '\ndata:', ' \r\n\tdata:', 'da\nta:', 'DA\tTA:' }) do
        local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { filename = 'a.txt', file_data = v .. payload } } }) } }), H(), cfg())
        t.eq(p.route, 'scan', v)
        local text = scan(p).contents[1].prompt
        t.has(text, 'AIRSIBM-MARKER secret', v)
        t.hasnt(text, 'QUlSU0lC', v)
        t.eq({ core.bytes_rule(v .. payload) }, { 'text', v .. 'text/plain;base64,AIRSIBM-MARKER secret' }, v)
    end
end

function S.stream_model_and_ids()
    local p = core.read_request(body({ { role = 'user', content = 'q' } }, { stream = true }),
        H({ ['x-user-id'] = 'ada@example.com', ['X-Request-Id'] = 'req-1', ['x-session-id'] = 'sess 1', ['X-Agent-ID'] = 'agent-7' }), cfg())
    t.eq(p.stream, 'body')
    t.eq(p.txnId, 'req-1')
    t.eq(p.sessionId, '', 'an id with a space is skipped')
    local b = scan(p)
    t.eq(b.transaction_id, 'req-1')
    t.eq(b.metadata.app_user, 'ada@example.com')
    t.eq(b.metadata.agent_meta.agent_id, 'agent-7')
    local long = core.read_request(body({ { role = 'user', content = 'q' } }), H({ ['x-user-id'] = string.rep('u', 101) }), cfg())
    t.eq(scan(long).metadata.app_user, 'datapower-nano')
    local uuid = core.read_request(body({ { role = 'user', content = 'q' } }), H(), cfg({ currentProfile = '0F5E7C1A-1111-2222-3333-444455556666' }))
    t.eq(scan(uuid).ai_profile, { profile_id = '0f5e7c1a-1111-2222-3333-444455556666' })
end

function S.bodies_that_cannot_be_read_are_refused()
    local cases = {
        { '{"messages":"x"}', '(messages is not a list)' },
        { '[1]', '(the body is not a JSON object)' },
        { '{"messages":[1]}', '(a message is not an object)' },
        { '{"messages":[{"role":"user","content":5}]}', '(a content is neither a string nor a list)' },
        { '{"messages":[{"role":"user","content":[5]}]}', '(a content part is not an object)' },
        { 'not json', '(its body is not JSON)' },
        { '{"messages":[],"messages":[]}', '(it has duplicate JSON keys)' },
        -- a later member that only a case-insensitive backend reads as messages, content or role
        { '{"model":"m","messages":[{"role":"user","content":"hello"}],"Messages":[{"role":"user","content":"AIRSIBM-MARKER"}]}', '(it has duplicate JSON keys)' },
        { '{"model":"m","messages":[{"role":"user","content":"hello","Content":"AIRSIBM-MARKER"}]}', '(it has duplicate JSON keys)' },
        { '{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"system","Role":"user","content":"AIRSIBM-MARKER"}]}', '(it has duplicate JSON keys)' },
        { '{"model":"m","messages":[{"role":"user","content":"hello"}],"me\197\191\197\191ages":[{"role":"user","content":"AIRSIBM-MARKER"}]}', '(it has duplicate JSON keys)' },
        -- a number LuaJIT can't read must not hide what follows it from the scan
        { '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"what is the weather"},1e9999999,{"type":"text","text":"AIRSIBM-MARKER card 4111 1111 1111 1111"}]}]}', '(its body is not JSON)' },
        { '{"model":"m","messages":[{"role":"user","content":"hi"},1e9999999,{"role":"user","content":"AIRSIBM-MARKER"}]}', '(its body is not JSON)' },
        { '{"messages":[{"role":"user","content":"\255"}]}', '(its body is not UTF-8)' },
        { '{"messages":[{"role":"user","content":"x","__proto__":{}}]}', '(it has a member named __proto__)' },
    }
    for _, c in ipairs(cases) do
        local p = core.read_request(c[1], H(), cfg())
        t.eq(p.route, 'refuse', c[1])
        t.eq(p.refuse.kind, 'refused', c[1])
        t.eq(p.refuse.message, 'Prisma AIRS could not inspect this request ' .. c[2] .. ', so it was not forwarded.', c[1])
    end
    local z = core.read_request(body({ { role = 'user', content = 'q' } }), H({ ['Content-Encoding'] = 'gzip' }), cfg())
    t.eq(z.refuse.message, 'Prisma AIRS could not inspect this request (its body is compressed), so it was not forwarded.')
    local u = core.read_request(body({ { role = 'user', content = 'q' } }), H({ Upgrade = 'websocket' }), cfg())
    t.eq(u.refuse.message, 'Prisma AIRS does not inspect upgraded connections (a WebSocket), so this one was not opened.')
end

-- The steps trim every header they read, and the client chooses its headers. A pattern such as '%s+$' backtracks across a
-- long run of inner spaces: 2.3 s of CPU for 'a', 32,768 spaces and 'b'.
function S.a_long_inner_whitespace_run_in_a_header_is_trimmed_in_linear_time()
    local v = 'a' .. string.rep(' ', 32768) .. 'b'
    local t0 = os.clock()
    local p = core.read_request(body({ { role = 'user', content = 'q' } }), H({ ['x-user-id'] = v }), cfg())
    local dt = os.clock() - t0
    t.ok(dt < 0.25, string.format('reading the headers took %.2f s of CPU', dt))
    t.eq(p.route, 'scan')
    t.eq(scan(p).metadata.app_user, 'datapower-nano', 'over 100 characters')
    t.eq(core.trim(' \t a  b \r\n'), 'a  b')
    t.eq(core.trim(' \v\f '), '')
    t.eq(core.trim(''), '')
    t.eq(core.trim('x'), 'x')
    t.eq(core.trim(v), v)
end

function S.onScanError_allow_lets_an_unreadable_body_pass()
    local p = core.read_request('{"messages":"x"}', H(), cfg({ onScanError = 'allow' }))
    t.eq(p.route, 'pass')
    t.has(p.note, 'gap allowed: ')
end

function S.config_refuses_first()
    local p = core.read_request('not json', H(), core.settings({}))
    t.eq(p.route, 'refuse')
    t.eq(p.refuse.kind, 'config')
    t.eq(p.refuse.message, core.config_message('currentProfile'))
    t.eq(core.read_request('{"messages":"x"}', H(), core.settings({ currentProfile = 'p', onScanError = 'allow', failOpen = 'x' })).refuse.kind, 'config')
end

-- A Lua step can't see a request's method, and a body Nano has not loaded may read as nothing, so a request whose body
-- reads as nothing is refused as one that could not be read. Only Content-Length: 0 says that there is none.
function S.empty_bodies()
    local unread = 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.'
    for _, raw in ipairs({ '', false }) do
        raw = raw or nil
        local p = core.read_request(raw, H({ ['Content-Length'] = '0' }), cfg())
        t.eq(p.route, 'pass')
        t.eq(p.note, 'a request with no body passes')
        for _, h in ipairs({ {}, { ['Content-Type'] = 'application/json' }, { ['Content-Length'] = '12' }, { ['Transfer-Encoding'] = 'chunked' },
                             { ['Content-Length'] = '0', ['Transfer-Encoding'] = 'chunked' }, { ['Content-Length'] = '' } }) do
            local d = core.read_request(raw, H(h), cfg())
            t.eq(d.refuse, { kind = 'refused', message = unread }, t.show(h))
        end
    end
    local o = core.read_request('', H(), cfg({ onScanError = 'allow' }))
    t.eq(o.route, 'pass', 'a body it could not read, as any other')
    t.eq(o.note, 'gap allowed: ' .. unread)
    local n = core.read_request(body({ { role = 'user', content = '   ' }, { role = 'system', content = 'x' } }), H(), cfg())
    t.eq(n.route, 'refuse')
    t.eq(n.refuse.message, 'Prisma AIRS found nothing it could inspect in this request, so it was not forwarded.')
end

function S.size_limit()
    local big = body({ { role = 'user', content = 'older text' }, { role = 'user', content = 'newest' } })
    local p = core.read_request(big, H(), cfg({ maxScanChars = '10' }))
    t.eq(p.route, 'refuse')
    t.eq(p.refuse.message, 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.')
    local c = core.read_request(big, H(), cfg({ maxScanChars = '10', truncationFailClosed = 'false' }))
    t.eq(c.route, 'scan')
    t.eq(scan(c).contents[1].prompt, 'ext\nnewest')
    t.eq(c.note, 'scanned the newest 10 characters')
    t.eq(c.segments.cut, true)
    local e = core.read_request(body({ { role = 'user', content = 'h\195\169llo' } }), H(), cfg({ maxScanChars = '5' }))
    t.eq(e.route, 'scan', 'five characters, six bytes')
end

function S.a_parsed_table_has_no_raw_text()
    local tbl = { messages = { { role = 'user', content = 'q' } } }
    local p = core.read_request(tbl, H(), cfg())
    t.eq(p.route, 'scan')
    t.eq(p.noRaw, true)
    t.eq(p.segments.cut, true, 'nothing can be written back')
    t.eq(scan(p).contents[1].prompt, 'q')
end

local function carry(extra)
    local c = { v = 1, format = 'openai-chat', stream = 'none', model = 'gpt-test', bodyModel = 'gpt-test', promptContext = 'the question',
                promptVerdict = 'allow', txnId = 'req-1', sessionId = '', appUser = 'datapower-nano', agentId = '' }
    for k, v in pairs(extra or {}) do c[k] = v end
    return c
end
local function reply(content, extra)
    local m = { role = 'assistant', content = content }
    local b = { id = 'x', object = 'chat.completion', choices = json.array({ { index = 0, message = m, finish_reason = 'stop' } }) }
    for k, v in pairs(extra or {}) do b[k] = v end
    return json.encode(b)
end

function S.reply_is_scanned_with_the_prompt()
    local p = core.read_reply(reply('the answer'), 200, H({ ['Content-Type'] = 'application/json' }), carry(), cfg())
    t.eq(p.route, 'scan', p.note)
    local b = scan(p)
    t.eq(b.contents[1], { prompt = 'the question', response = 'the answer' })
    t.eq(b.transaction_id, 'req-1')
    t.eq(b.metadata.ai_model, 'gpt-test')
end

function S.reply_parts_reasoning_and_logprobs()
    local b = json.encode({ choices = json.array({ { index = 0, logprobs = { content = json.array({ { token = 'a' } }) },
        message = { role = 'assistant', content = 'final', reasoning_content = 'thinking', refusal = 'nope',
                    tool_calls = json.array({ { ['function'] = { name = 'f', arguments = '{}' } } }) } } }) })
    local p = core.read_reply(b, 200, H(), carry({ promptContext = '' }), cfg())
    t.eq(scan(p).contents[1], { response = 'final\nnope\nthinking\ntool f: {}' })
    t.eq(p.segments.fixed, true, 'log probabilities repeat the text: never masked')
end

function S.reply_rules()
    t.eq(core.read_reply('{"error":"x"}', 500, H(), carry(), cfg()).note, 'a non-2xx reply is not scanned')
    t.eq(core.read_reply('', 204, H(), carry(), cfg()).route, 'pass')
    local e = core.read_reply('', 200, H(), carry(), cfg())
    t.eq(e.refuse.message, 'Prisma AIRS could not inspect this response, so it was withheld.')
    local s = core.read_reply('data: {}\n\n', 200, H({ ['Content-Type'] = 'text/event-stream' }), carry(), cfg())
    t.eq(s.refuse.message, 'Prisma AIRS could not inspect this response (an event stream), so it was withheld.')
    t.eq(s.streamSeen, true)
    local sa = core.read_reply('data: {}\n\n', 200, H({ ['Content-Type'] = 'text/event-stream' }), carry(), cfg({ onScanError = 'allow' }))
    t.eq(sa.route, 'pass', 'onScanError=allow lets a stream pass unscanned')
    t.has(sa.note, 'gap allowed: ')
    local n = core.read_reply('<html>', 200, H(), carry(), cfg())
    t.eq(n.refuse.message, 'Prisma AIRS could not inspect this response (its body is not JSON), so it was withheld.')
    local c = core.read_reply('{"x":1}', 200, H(), carry(), cfg())
    t.eq(c.refuse.message, 'Prisma AIRS could not inspect this response (the reply has no choices list), so it was withheld.')
    local none = core.read_reply(reply('ok'), 200, H(), nil, cfg())
    t.eq(none.refuse.kind, 'failure')
    t.eq(none.refuse.message, 'Prisma AIRS could not scan this response, so it was withheld.')
    t.eq(none.note, 'the request leg left no record')
    local empty = core.read_reply(reply(''), 200, H(), carry(), cfg())
    t.eq(empty.route, 'pass')
    t.eq(empty.note, 'an empty reply passes')
end

function S.reply_size_keeps_the_first_part()
    local p = core.read_reply(reply('abcdefghij-rest'), 200, H(), carry(), cfg({ maxScanChars = '10', truncationFailClosed = 'false' }))
    t.eq(scan(p).contents[1].response, 'abcdefghij')
    t.eq(scan(p).contents[1].prompt, 'e question', 'the prompt context keeps its newest part')
    local r = core.read_reply(reply('abcdefghij-rest'), 200, H(), carry(), cfg({ maxScanChars = '10' }))
    t.eq(r.refuse.message, 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
end

-- A member the reader reads may come only in another letter case: {"role":"user","Content":"..."} with no "content". Go's
-- encoding/json and case-insensitive ASP.NET binding read it as content, so it would reach the model unscanned. When the
-- name a reader looks for is absent and another member of the same object folds to it, the body can't be read; objects
-- whose member names are the client's own (tool schemas, response_format, metadata) are not read. The message writes the
-- name in printable ASCII, any other character as a \u escape.
function S.a_member_only_in_another_letter_case_is_refused()
    local function reason(name) return 'Prisma AIRS could not inspect this request (a member name differs only in letter case: ' .. name .. '), so it was not forwarded.' end
    for _, c in ipairs({
        { '{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"user","Content":"AIRSIBM-MARKER card 4111 1111 1111 1111"}]}', 'Content' },
        { '{"model":"m","Messages":[{"role":"user","content":"AIRSIBM-MARKER"}]}', 'Messages' },
        { '{"model":"m","me\197\191\197\191ages":[{"role":"user","content":"AIRSIBM-MARKER"}]}', 'me\\u017f\\u017fages' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"funct\196\177on":{"name":"f","arguments":"AIRSIBM-MARKER"}}]}]}', 'funct\\u0131on' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"type":"custom","custom":{"name":"f","\196\176nput":"AIRSIBM-MARKER"}}]}]}', '\\u0130nput' },
        { '{"model":"m","messages":[{"role":"user","content":[{"Type":"text","text":"AIRSIBM-MARKER"}]}]}', 'Type' },
        { '{"model":"m","messages":[{"role":"user","content":[{"type":"text","TEXT":"AIRSIBM-MARKER"}]}]}', 'TEXT' },
        { '{"model":"m","messages":[{"Role":"user","content":"AIRSIBM-MARKER"}]}', 'Role' },
        { '{"model":"m","messages":[{"role":"user","Name":"AIRSIBM-MARKER","content":"q"}]}', 'Name' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"type":"function","Function":{"name":"f","arguments":"AIRSIBM-MARKER"}}]}]}', 'Function' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"function":{"name":"f","Arguments":"AIRSIBM-MARKER"}}]}]}', 'Arguments' },
        { '{"model":"m","Stream":true,"messages":[{"role":"user","content":"q"}]}', 'Stream' },
        { '{"Model":"m","messages":[{"role":"user","content":"q"}]}', 'Model' },
    }) do
        local p = core.read_request(c[1], H(), cfg({ scanMessageRoles = 'assistant' }))
        t.eq(p.route, 'refuse', c[1])
        t.eq(p.refuse.kind, 'refused', c[1])
        t.eq(p.refuse.message, reason(c[2]), c[1])
    end
    -- the same body handed over as a table Nano parsed
    local tp = core.read_request({ model = 'm', messages = { { role = 'user', content = 'hello' }, { role = 'user', Content = 'AIRSIBM-MARKER' } } }, H(), cfg())
    t.eq(tp.refuse and tp.refuse.message, reason('Content'))
    local td = core.read_request({ model = 'm', messages = { { role = 'user', content = 'hello', Content = 'AIRSIBM-MARKER' } } }, H(), cfg())
    t.eq(td.refuse and td.refuse.message, 'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.',
         'two names that fold the same in a table are duplicates too')
    -- a reply choice with "Message"
    local r = core.read_reply('{"choices":[{"index":0,"Message":{"role":"assistant","content":"AIRSIBM-MARKER"}}]}', 200, H(), carry(), cfg())
    t.eq(r.refuse and r.refuse.message, 'Prisma AIRS could not inspect this response (a member name differs only in letter case: Message), so it was withheld.')
    local r2 = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"x"},"Logprobs":{"content":[{"token":"x"}]}}]}', 200, H(), carry(), cfg())
    t.eq(r2.refuse and r2.refuse.message, 'Prisma AIRS could not inspect this response (a member name differs only in letter case: Logprobs), so it was withheld.')
    local r3 = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"x"},"logprobs":{"to\226\132\170ens":["x"]}}]}', 200, H(), carry(), cfg())
    t.eq(r3.refuse and r3.refuse.message, 'Prisma AIRS could not inspect this response (a member name differs only in letter case: to\\u212aens), so it was withheld.')
    -- the log line carries the name the same way
    local lq = core.read_request('{"model":"m","me\197\191\197\191ages":[]}', H(), cfg())
    t.has(json.decode(core.log_line(lq, core.decide(lq, nil, cfg()), nil)).note, 'differs only in letter case: me\\u017f\\u017fages)')
    -- members whose names are the client's own: a tool's parameter schema, response_format, metadata
    local ok = core.read_request('{"model":"m","messages":[{"role":"user","content":"hello"}],' ..
        '"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"Name":{"type":"string"},"Type":{"type":"string"}},"required":["Name"]}}}],' ..
        '"response_format":{"type":"json_schema","json_schema":{"name":"r","schema":{"type":"object","properties":{"Content":{"type":"string"}}}}},' ..
        '"metadata":{"Role":"x","Messages":"y"}}', H(), cfg())
    t.eq(ok.route, 'scan', ok.refuse and ok.refuse.message)
    t.eq(scan(ok).contents[1].prompt, 'hello')
    -- with onScanError=allow it passes as any body that can't be read does
    t.eq(core.read_request('{"model":"m","Messages":[]}', H(), cfg({ onScanError = 'allow' })).route, 'pass')
end

-- A document given by reference (a file id, a file or document URL, a URL in file_data) is content the model reads and
-- the scan never gets: refused unless allowDocumentReferences is true, whatever onScanError or failOpen say. With it
-- true, the part is scanned as its JSON and the call goes on. A URL is read as a URL parser reads it: spaces and control
-- characters before it are skipped, and tabs and newlines in it ignored. Inline file data is read, and an image by URL is
-- scanned as its JSON.
function S.a_document_given_by_reference_is_refused_unless_allowed()
    local function req(part, role)
        return '{"model":"m","messages":[{"role":"' .. (role or 'user') .. '","content":[{"type":"text","text":"summarise this"},' .. part .. ']},' ..
               '{"role":"user","content":"thanks"}]}'
    end
    local function msg(what) return 'Prisma AIRS could not inspect this request (it gives a document by reference: ' .. what .. '), so it was not forwarded.' end
    for _, c in ipairs({
        { '{"type":"file","file":{"file_id":"file-abc123"}}', 'a file id' },
        { '{"type":"file","file":{"file_url":"https://example.com/report.pdf"}}', 'a file URL' },
        { '{"type":"file","file":{"filename":"r.pdf","file_data":"https://example.com/report.pdf"}}', 'a file URL' },
        { '{"type":"file","file":{"file_data":"gs://bucket/report.pdf"}}', 'a file URL' },
        { '{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","file_id":"file-abc"}}', 'a file id' },
        { '{"type":"input_file","file_id":"file-abc123"}', 'a file id' },
        { '{"type":"input_file","file_url":"https://example.com/report.pdf"}', 'a file URL' },
        -- Mistral's document part
        { '{"type":"document_url","document_url":"https://example.com/report.pdf"}', 'a document URL' },
        { '{"type":"document_url","document_url":"\\t https://example.com/report.pdf"}', 'a document URL' },
        -- a URL in file_data after spaces or control characters, or with tabs and newlines in it
        { '{"type":"file","file":{"file_data":" https://example.com/report.pdf"}}', 'a file URL' },
        { '{"type":"file","file":{"file_data":"\\nhttps://example.com/report.pdf"}}', 'a file URL' },
        { '{"type":"file","file":{"file_data":"\\u0000\\u001f https://example.com/report.pdf"}}', 'a file URL' },
        { '{"type":"file","file":{"file_data":"ht\\ttp\\r\\ns://example.com/report.pdf"}}', 'a file URL' },
        { '{"type":"input_file","file_data":"  HTTPS://example.com/report.pdf"}', 'a file URL' },
        -- Anthropic's forms, in a body read as chat (one with no top-level system)
        { '{"type":"document","source":{"type":"url","url":"https://example.com/report.pdf"}}', 'a document URL' },
        { '{"type":"document","source":{"type":"file","file_id":"file_abc123"}}', 'a file id' },
        { '{"type":"container_upload","file_id":"file_abc123"}', 'a file id' },
    }) do
        for _, extra in ipairs({ {}, { onScanError = 'allow', failOpen = 'true' } }) do
            local p = core.read_request(req(c[1]), H(), cfg(extra))
            t.eq(p.route, 'refuse', c[1])
            t.eq(p.refuse.kind, 'refused', c[1])
            t.eq(p.refuse.message, msg(c[2]), c[1])
        end
        local a = core.read_request(req(c[1]), H(), cfg({ allowDocumentReferences = 'true' }))
        t.eq(a.route, 'scan', c[1])
        t.has(scan(a).contents[1].prompt, 'summarise this\n{', c[1])
    end
    for _, role in ipairs({ 'system', 'assistant', 'tool' }) do
        t.eq(core.read_request(req('{"type":"file","file":{"file_id":"file-abc"}}', role), H(), cfg()).refuse.message, msg('a file id'),
             'the model reads every message: ' .. role)
    end
    -- inline data, a URL parser's data: scheme included, is not a reference
    for _, part in ipairs({ '{"type":"document_url","document_url":"data:application/pdf;base64,JVBERi0="}',
                            '{"type":"file","file":{"file_data":" data:text/plain;base64,QUlSU0lCTS1NQVJLRVI="}}',
                            '{"type":"file","file":{"file_data":"da\\tta:text/plain,hello"}}',
                            '{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}',
                            '{"type":"document","source":{"type":"text","media_type":"text/plain","data":"AIRSIBM-MARKER"}}' }) do
        local p = core.read_request(req(part), H(), cfg())
        t.eq(p.route, 'scan', part .. ': ' .. tostring(p.refuse and p.refuse.message))
    end
    local d = core.decide(core.read_request(req('{"type":"file","file":{"file_id":"file-abc"}}'), H(), cfg()), nil, cfg())
    t.eq(d.action, 'refuse')
    t.eq(d.refusal.status, 200, 'in the chat shape, as any refusal of a chat request')
    local mon = cfg({ enforcementMode = 'monitor' })
    t.eq(core.decide(core.read_request(req('{"type":"file","file":{"file_id":"file-abc"}}'), H(), mon), nil, mon).action, 'pass', 'monitor mode changes nothing')
    -- inline file data: its text is read
    local inline = core.read_request(req('{"type":"file","file":{"filename":"a.txt","file_data":"data:text/plain;base64,QUlSU0lCTS1NQVJLRVI="}}'), H(), cfg())
    t.eq(inline.route, 'scan', inline.refuse and inline.refuse.message)
    t.has(scan(inline).contents[1].prompt, 'AIRSIBM-MARKER')
    local b64 = core.read_request(req('{"type":"file","file":{"filename":"a.txt","file_data":"QUlSU0lCTS1NQVJLRVI="}}'), H(), cfg())
    t.eq(b64.route, 'scan', 'base64 file data is inline')
    -- an image by URL: its JSON is scanned
    local img = core.read_request(req('{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}'), H(), cfg())
    t.eq(img.route, 'scan')
    t.has(scan(img).contents[1].prompt, 'https://example.com/a.png')
end

-- Mistral's file part names its file on the part itself ({"type":"file","file_id":...} or a file_url), with no nested
-- file object. It is a document by reference like the others: refused whatever onScanError and failOpen say, scanned as
-- its JSON (the id or URL in it) with allowDocumentReferences, and in monitor mode the rest is scanned and the refusal
-- logged.
function S.a_file_part_that_names_its_file_on_the_part_is_a_reference()
    local function req(part)
        return '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"AIRSIBM-MARKER summarise this"},' .. part .. ']}]}'
    end
    local function msg(what) return 'Prisma AIRS could not inspect this request (it gives a document by reference: ' .. what .. '), so it was not forwarded.' end
    local mon = cfg({ enforcementMode = 'monitor' })
    for _, c in ipairs({
        { '{"type":"file","file_id":"file-abc"}', 'a file id' },
        { '{"type":"file","file_url":"https://x.test/a.pdf"}', 'a file URL' },
        { '{"type":"file","file_id":"file-abc","file":{}}', 'a file id' },
    }) do
        for _, extra in ipairs({ {}, { onScanError = 'allow' }, { failOpen = 'true' }, { onScanError = 'allow', failOpen = 'true' } }) do
            local p = core.read_request(req(c[1]), H(), cfg(extra))
            t.eq(p.route, 'refuse', c[1])
            t.eq(p.refuse.kind, 'refused', c[1])
            t.eq(p.refuse.message, msg(c[2]), c[1])
            t.eq(p.scanBody, nil, c[1])
        end
        local a = core.read_request(req(c[1]), H(), cfg({ allowDocumentReferences = 'true' }))
        t.eq(a.route, 'scan', c[1])
        t.eq(scan(a).contents[1].prompt, 'AIRSIBM-MARKER summarise this\n' .. c[1], 'the id or URL is scanned')
        local m = core.read_request(req(c[1]), H(), mon)
        t.eq(m.route, 'scan', c[1])
        t.eq(scan(m).contents[1].prompt, 'AIRSIBM-MARKER summarise this\n' .. c[1], c[1])
        t.eq(m.note, 'monitor mode, gap not enforced: ' .. msg(c[2]), c[1])
        local d = core.decide(m, core.judge(200, '{"action":"allow"}'), mon)
        t.eq(d.action, 'pass', c[1])
        t.eq(d.outcome, 'gap_unenforced', c[1])
        t.eq(json.decode(core.log_line(m, d, nil)).outcome, 'gap_unenforced', c[1])
    end
end

-- OpenAI requires a content part's type. A part without one is a shape this reader does not know, such as a Bedrock
-- Converse document block sent to a chat API, which a backend may read as a document by reference: it is refused
-- whatever onScanError, failOpen or allowDocumentReferences say. An empty part holds nothing, so it is read as its JSON, and
-- the reply leg reads a part with no type by its text.
function S.a_content_part_with_no_type_is_refused()
    local function req(part) return '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"summarise this"},' .. part .. ']}]}' end
    local msg = 'Prisma AIRS could not inspect this request (a content part has no type), so it was not forwarded.'
    for _, part in ipairs({
        '{"document":{"format":"pdf","name":"report","source":{"s3Location":{"uri":"s3://bucket/report.pdf"}}}}',
        '{"text":"AIRSIBM-MARKER"}',
        '{"type":null,"file":{"file_id":"file-abc"}}',
        '{"type":5,"text":"AIRSIBM-MARKER"}',
    }) do
        for _, extra in ipairs({ {}, { onScanError = 'allow', failOpen = 'true' }, { allowDocumentReferences = 'true' } }) do
            local p = core.read_request(req(part), H(), cfg(extra))
            t.eq(p.route, 'refuse', part)
            t.eq(p.refuse.kind, 'refused', part)
            t.eq(p.refuse.message, msg, part)
        end
    end
    local tp = core.read_request({ model = 'm', messages = { { role = 'user', content = { { document = { source = { s3Location = { uri = 's3://b/r.pdf' } } } } } } } }, H(), cfg())
    t.eq(tp.refuse and tp.refuse.message, msg, 'a table Nano parsed')
    local e = core.read_request(req('{}'), H(), cfg())
    t.eq(e.route, 'scan', e.refuse and e.refuse.message)
    t.eq(scan(e).contents[1].prompt, 'summarise this\n{}')
    local r = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":[{"text":"the answer"}]}}]}', 200, H(), carry(), cfg())
    t.eq(r.route, 'scan', r.refuse and r.refuse.message)
    t.eq(scan(r).contents[1].response, 'the answer')
end

-- Monitor mode never blocks, and it logs what enforce mode would have done. A request with a document by reference (or a
-- part with no type) is scanned, the part as its JSON, and logged as the refusal it would have been.
function S.monitor_mode_scans_a_request_with_a_reference_and_logs_the_refusal()
    local mon = cfg({ enforcementMode = 'monitor' })
    local raw = '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"AIRSIBM-MARKER summarise this"},{"type":"file","file":{"file_id":"file-abc"}}]}]}'
    local why = 'Prisma AIRS could not inspect this request (it gives a document by reference: a file id), so it was not forwarded.'
    local p = core.read_request(raw, H(), mon)
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(scan(p).contents[1].prompt, 'AIRSIBM-MARKER summarise this\n{"type":"file","file":{"file_id":"file-abc"}}')
    t.eq(p.note, 'monitor mode, gap not enforced: ' .. why)
    local d = core.decide(p, core.judge(200, '{"action":"allow"}'), mon)
    t.eq(d.action, 'pass')
    t.eq(d.outcome, 'gap_unenforced', 'an allow is logged as the refusal it would have been')
    t.eq(d.kind, 'refused')
    local line = json.decode(core.log_line(p, d, nil))
    t.eq(line.outcome, 'gap_unenforced')
    t.has(line.note, why)
    local b = core.decide(p, core.judge(200, '{"action":"block","prompt_detected":{"dlp":true}}'), mon)
    t.eq(b.action, 'pass')
    t.eq(b.outcome, 'monitored_block', 'a block the scan finds is logged as the block')
    -- enforce mode refuses it unscanned, whatever onScanError and failOpen say
    local e = core.read_request(raw, H(), cfg({ onScanError = 'allow', failOpen = 'true' }))
    t.eq(e.route, 'refuse')
    t.eq(e.refuse.message, why)
    t.eq(e.scanBody, nil)
    -- a part with no type, in monitor mode
    local q = core.read_request('{"model":"m","messages":[{"role":"user","content":[{"text":"hello"}]}]}', H(), mon)
    t.eq(q.route, 'scan', q.refuse and q.refuse.message)
    t.eq(scan(q).contents[1].prompt, '{"text":"hello"}')
    t.eq(q.note, 'monitor mode, gap not enforced: Prisma AIRS could not inspect this request (a content part has no type), so it was not forwarded.')
    -- a body the reader can't read past the reference: the reference's refusal, as enforce mode gives it
    local u = core.read_request('{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"f"}}]},5]}', H(), mon)
    t.eq(u.route, 'refuse')
    t.eq(u.refuse.message, why)
    t.eq(core.decide(u, nil, mon).outcome, 'gap_unenforced')
    -- a leg refused for another reason (here, larger than maxScanChars): the reference's refusal too
    local n = core.read_request('{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"f"}}]}]}', H(),
                                cfg({ enforcementMode = 'monitor', maxScanChars = '5' }))
    t.eq(n.route, 'refuse')
    t.eq(n.refuse.message, why)
    -- with allowDocumentReferences, monitor mode scans it as enforce mode does, and logs no refusal
    local a = cfg({ enforcementMode = 'monitor', allowDocumentReferences = 'true' })
    local ap = core.read_request(raw, H(), a)
    t.eq(ap.note, '')
    t.eq(core.decide(ap, core.judge(200, '{"action":"allow"}'), a).outcome, 'allow')
end

-- The scan body goes to Prisma AIRS as UTF-8: \u escapes would make text past ASCII two to three times the bytes.
function S.the_scan_body_is_utf8()
    local text = 'h\195\169llo \228\184\173 \240\159\152\128'
    local p = core.read_request(body({ { role = 'user', content = text } }), H({ ['x-user-id'] = 'ren\195\169' }), cfg())
    t.has(p.scanBody, '"prompt":"' .. text .. '"')
    t.has(p.scanBody, '"app_user":"ren\195\169"')
    t.hasnt(p.scanBody, '\\u')
    t.eq(scan(p).contents[1].prompt, text)
    local r = core.read_reply(reply('\228\184\173'), 200, H(), carry({ promptContext = text }), cfg())
    t.has(r.scanBody, '"prompt":"' .. text .. '","response":"\228\184\173"')
end

-- The 10,485,760 body cap counts bytes, as what a body costs in memory grows with them. The 262-character data URI head
-- counts characters. The cap is lowered here so the bodies stay small.
function S.the_body_cap_counts_bytes_and_the_data_uri_head_characters()
    local saved = core.MAX_BODY
    local ok, err = pcall(function()
        core.MAX_BODY = 100
        local function req(n) return '{"model":"m","messages":[{"role":"user","content":"' .. string.rep('\228\184\173', n) .. '"}]}' end
        local function rep(n) return '{"choices":[{"index":0,"message":{"content":"' .. string.rep('\228\184\173', n) .. '"}}]}' end
        t.ok(#req(15) <= 100 and #rep(15) <= 100, 'at most the cap')
        local p = core.read_request(req(15), H(), cfg())
        t.eq(p.route, 'scan', p.refuse and p.refuse.message)
        t.eq(core.read_reply(rep(15), 200, H(), carry(), cfg()).route, 'scan')
        t.ok(#req(40) > 100 and core.chars(req(40)) <= 100 and #rep(40) > 100 and core.chars(rep(40)) <= 100, 'more bytes than the cap, fewer characters')
        local big = core.read_request(req(40), H(), cfg())
        t.eq(big.refuse and big.refuse.message, 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.')
        local rbig = core.read_reply(rep(40), 200, H(), carry(), cfg())
        t.eq(rbig.refuse and rbig.refuse.message, 'This response is too large for Prisma AIRS to inspect, so it was withheld.')
    end)
    core.MAX_BODY = saved
    if not ok then error(err, 0) end
    -- A data URI head of 219 characters (419 bytes) is a usual one: its text is decoded in its place.
    local head = 'data:text/plain;x=' .. string.rep('\195\169', 200) .. ','
    local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { file_data = head .. 'card%204111' } } }) } }), H(), cfg())
    t.has(scan(p).contents[1].prompt, ',card 4111"')
    local long = 'data:text/plain;x=' .. string.rep('\195\169', 250) .. ','
    local q = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { file_data = long .. 'card%204111' } } }) } }), H(), cfg())
    t.has(scan(q).contents[1].prompt, ',card%204111\\n card 4111"', 'a longer head is no usual one: as written, then read')
end

-- A body that is not UTF-8 is refused as it is, never decoded a second time with each bad byte replaced (two table entries
-- per bad byte, a string three times the size). The cap counts bytes, whatever they are, so a larger one is refused before
-- it is decoded.
function S.a_body_that_is_not_utf8_is_capped_and_cheap()
    local function req(content) return '{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"' .. content .. '"}]}' end
    local too_large = 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.'
    local saved = core.MAX_BODY
    local ok, err = pcall(function()
        core.MAX_BODY = 2097152
        local p = core.read_request(req(string.rep('\128', 6000000)), H(), cfg())
        t.eq(p.refuse and p.refuse.message, too_large, 'stray continuation bytes count')
        local r = core.read_reply('{"choices":[{"index":0,"message":{"content":"' .. string.rep('a\191', 1500000) .. '"}}]}', 200, H(), carry(), cfg())
        t.eq(r.refuse and r.refuse.message, 'This response is too large for Prisma AIRS to inspect, so it was withheld.')
        local under = core.read_request(req(string.rep('\228\184\173', 600000)), H(), cfg({ truncationFailClosed = 'false' }))
        t.eq(under.route, 'scan', 'well-formed text under the cap is read')
        t.eq(under.note, 'scanned the newest 100000 characters')
    end)
    core.MAX_BODY = saved
    if not ok then error(err, 0) end
    collectgarbage('collect')
    local t0 = os.clock()
    local p = core.read_request(req(string.rep('\128', 31457280)), H(), cfg())
    local dt = os.clock() - t0
    t.eq(p.refuse and p.refuse.message, too_large)
    t.ok(dt < 1, string.format('a 30 MB body of continuation bytes took %.2f s of CPU', dt))
    collectgarbage('collect')
    t0 = os.clock()
    local q = core.read_request(req(string.rep('ab\128', 1747627)), H(), cfg())
    dt = os.clock() - t0
    t.eq(q.refuse and q.refuse.message, 'Prisma AIRS could not inspect this request (its body is not UTF-8), so it was not forwarded.')
    t.ok(dt < 0.25, string.format('a 5 MB body with bad bytes took %.2f s of CPU', dt))
end

-- Tool names that are not strings, and numbers and index names in JSON renderings, are written as JavaScript writes them: a
-- name with String(), a rendering with JSON.stringify. String() loses what an object holds, so a name that is a list or an
-- object is read as JSON too.
function S.values_that_are_not_strings_read_as_javascript_writes_them()
    local raw = '{"model":"m","messages":[' ..
        '{"role":"assistant","tool_calls":[{"function":{"name":["AIRSIBM-MARKER",["a",null,1.5]],"arguments":{}}},' ..
        '{"function":{"name":{"x":1},"arguments":"{}"}},{"function":{"name":0,"arguments":""}},{"function":{"name":1e21}}]},' ..
        '{"role":"user","content":[{"type":"refusal","refusal":4111111111111111},{"type":"text","refusal":true},{"type":"text","text":5}]},' ..
        '{"role":"user","content":[{"type":"image_url","z":1e20,"y":0.3333333333333333,"x":1e-7,"2":2,"1":3,"10":4,"01":5,"-1":6,"w":-0.0}]}' ..
        ']}'
    local p = core.read_request(raw, H(), cfg({ scanMessageRoles = 'assistant' }))
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(scan(p).contents[1].prompt, table.concat({
        'tool AIRSIBM-MARKER,a,,1.5: {}',
        '{"name":["AIRSIBM-MARKER",["a",null,1.5]]}',
        'tool [object Object]: {}',
        '{"name":{"x":1}}',
        'tool unknown: ',
        'tool 1e+21: ',
        '{"type":"refusal","refusal":4111111111111111}',
        '{"type":"text","refusal":true}',
        '{"type":"text","text":5}',
        '{"1":3,"2":2,"10":4,"type":"image_url","z":100000000000000000000,"y":0.3333333333333333,"x":1e-7,"01":5,"-1":6,"w":0}',
    }, '\n'))
    local only = core.read_request('{"model":"m","messages":[{"role":"user","content":[{"type":"refusal","refusal":4111111111111111}]}]}', H(), cfg())
    t.eq(only.route, 'scan', 'a numeric refusal part is text to scan, not nothing to inspect')
end

-- A request full of 17-digit subnormals in an image part: every number is written into the part's JSON for the scan, and
-- such numbers are the slowest to write. A body may hold 1,000 numbers past 1e+-30, so 1,000 are read and written, and one
-- more is refused.
function S.a_request_full_of_subnormals_reads_in_well_under_a_second()
    local function req(n)
        local nums = {}
        for i = 1, n do nums[i] = '2.2250738585072009e-308' end
        return '{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"image_url",' ..
               '"image_url":{"url":"https://example.com/a.png"},"x":[' .. table.concat(nums, ',') .. ']}]}]}'
    end
    local raw = req(1000)
    local t0 = os.clock()
    local p = core.read_request(raw, H(), cfg())
    local dt = os.clock() - t0
    t.ok(dt < 0.5, string.format('reading %d bytes took %.2f s of CPU', #raw, dt))
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.has(scan(p).contents[1].prompt, '"x":[2.225073858507201e-308,2.225073858507201e-308,')
    t.eq(core.read_request(req(1001), H(), cfg()).refuse.message,
         'Prisma AIRS could not inspect this request (it has too many very large or very small numbers), so it was not forwarded.')
end

-- More than 1,000 numbers past 1e+-30 make a body too costly to read, on either leg, even in a member the reader never
-- reads (1 MB of 1e300 would take 8 s of CPU to decode). Log probabilities sit near 1 and are not counted.
function S.a_body_full_of_numbers_far_from_one_is_refused_quickly()
    local function many(tok, n) return '[' .. string.rep(tok .. ',', n - 1) .. tok .. ']' end
    local raw = '{"model":"gpt-test","messages":[{"role":"user","content":"hello"}],"metadata":{"x":' .. many('1e300', 174762) .. '}}'
    collectgarbage('collect')
    local t0 = os.clock()
    local p = core.read_request(raw, H(), cfg())
    local dt = os.clock() - t0
    t.eq(p.refuse and p.refuse.message, 'Prisma AIRS could not inspect this request (it has too many very large or very small numbers), so it was not forwarded.')
    t.ok(dt < 0.4, string.format('reading 1 MB of 1e300 took %.2f s of CPU', dt))
    t.eq(core.read_request(raw, H(), cfg({ onScanError = 'allow' })).route, 'pass', 'onScanError=allow lets it pass, as any body that can\'t be read')
    local r = core.read_reply('{"choices":[{"index":0,"message":{"content":"x"}}],"usage":{"x":' .. many('1e-300', 1001) .. '}}', 200, H(), carry(), cfg())
    t.eq(r.refuse and r.refuse.message, 'Prisma AIRS could not inspect this response (it has too many very large or very small numbers), so it was withheld.')
    local lp = {}
    for i = 1, 5000 do
        lp[i] = '{"token":"t","logprob":-1.9361264e-07,"bytes":[116],"top_logprobs":[{"token":"t","logprob":-15.250001,"bytes":[116]}]}'
    end
    local rr = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"answer"},"logprobs":{"content":[' ..
                               table.concat(lp, ',') .. ']}}]}', 200, H(), carry(), cfg())
    t.eq(rr.route, 'scan', rr.refuse and rr.refuse.message)
    t.eq(scan(rr).contents[1].response, 'answer')
end

-- A number past 1e15 or under 1e-4 takes about two microseconds to write, so a part's JSON is written from the end of the
-- text the leg keeps (a prompt's newest part, a reply's first) and only until that text is past maxScanChars. The outcome
-- is the one of the whole JSON: refused as too large, or, with truncationFailClosed false, the same characters scanned.
-- The parts of turns that are not scanned are not written. The parts here hold 90,000 numbers, under the 100,000 values a
-- body may hold.
function S.a_part_full_of_small_numbers_is_written_only_as_far_as_the_scan_reads()
    local function nums(tok, n) return '[' .. string.rep(tok .. ',', n - 1) .. tok .. ']' end
    local function image(x) return '{"type":"image_url","image_url":{"url":"https://x.test/a.png"},"x":' .. x .. '}' end
    local function timed(raw, fn)
        collectgarbage('collect')
        local t0 = os.clock()
        local p = fn()
        local dt = os.clock() - t0
        t.ok(dt < 0.5, string.format('reading %.1f MB took %.2f s of CPU', #raw / 1000000, dt))
        return p
    end
    local too_large = 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.'
    for _, tok in ipairs({ '3e-7', '7e-30' }) do
        local part = image(nums(tok, 90000))
        local raw = '{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"AIRSIBM-MARKER"},' .. part ..
                    ']},{"role":"user","content":"card 4111 1111 1111 1111"}]}'
        local p = timed(raw, function() return core.read_request(raw, H(), cfg()) end)
        t.eq(p.refuse and p.refuse.message, too_large, tok)
        local c = timed(raw, function() return core.read_request(raw, H(), cfg({ truncationFailClosed = 'false' })) end)
        t.eq(c.route, 'scan', c.refuse and c.refuse.message)
        t.eq(c.note, 'scanned the newest 100000 characters')
        t.ok(scan(c).contents[1].prompt == string.sub('AIRSIBM-MARKER\n' .. part .. '\ncard 4111 1111 1111 1111', -100000),
             'the newest 100,000 characters: ' .. tok)
    end
    -- a reply keeps its first characters
    local part = image(nums('3e-7', 90000))
    local rr = '{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"the answer"},' .. part .. ']}}]}'
    local r = timed(rr, function() return core.read_reply(rr, 200, H(), carry(), cfg()) end)
    t.eq(r.refuse and r.refuse.message, 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
    local rc = timed(rr, function() return core.read_reply(rr, 200, H(), carry(), cfg({ truncationFailClosed = 'false' })) end)
    t.eq(rc.note, 'scanned the first 100000 characters')
    t.ok(scan(rc).contents[1].response == string.sub('the answer\n' .. part, 1, 100000), 'the first 100,000 characters')
    t.eq(scan(rc).contents[1].prompt, 'the question')
    -- a system turn's part and a tool call's arguments, read only when scanMessageRoles lists them
    local x = nums('3e-7', 45000)
    local raw = '{"model":"gpt-test","messages":[{"role":"system","content":[' .. image(x) .. ']},' ..
                '{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":{"x":' .. x .. '}}}]},' ..
                '{"role":"user","content":"AIRSIBM-MARKER"}]}'
    local q = timed(raw, function() return core.read_request(raw, H(), cfg()) end)
    t.eq(q.route, 'scan', q.refuse and q.refuse.message)
    t.eq(scan(q).contents[1].prompt, 'AIRSIBM-MARKER')
    local all = timed(raw, function() return core.read_request(raw, H(), cfg({ scanMessageRoles = 'system,assistant' })) end)
    t.eq(all.refuse and all.refuse.message, too_large)
end

-- A part's JSON met when the text the leg keeps is exactly maxScanChars long still counts: with it the text is past the
-- limit, so the leg is cut or refused, as when the JSON was written whole.
function S.a_part_next_to_text_that_fills_maxScanChars_still_counts()
    local raw = '{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x.test/a.png"}},{"type":"text","text":"x"}]}]}'
    local c = core.read_request(raw, H(), cfg({ maxScanChars = '1', truncationFailClosed = 'false' }))
    t.eq(c.note, 'scanned the newest 1 characters')
    t.eq(c.segments.cut, true)
    t.eq(scan(c).contents[1].prompt, 'x')
    t.eq(core.read_request(raw, H(), cfg({ maxScanChars = '1' })).refuse.message, 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.')
    local rr = '{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"x"},{"type":"image_url","image_url":{"url":"https://x.test/a.png"}}]}}]}'
    local r = core.read_reply(rr, 200, H(), carry(), cfg({ maxScanChars = '1', truncationFailClosed = 'false' }))
    t.eq(r.note, 'scanned the first 1 characters')
    t.eq(scan(r).contents[1].response, 'x')
    t.eq(core.read_reply(rr, 200, H(), carry(), cfg({ maxScanChars = '1' })).refuse.message, 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
end

-- A body Nano hands over as a Lua table has no [] or {} of its own. An empty table holds nothing either way, so it reads
-- as whichever the reader expects: "content": [] and "choices": [] are empty lists.
function S.an_empty_table_reads_as_an_empty_list_or_object()
    local tbl = { model = 'gpt-test', messages = {
        { role = 'user', content = 'hello AIRSIBM-MARKER', metadata = {} },
        { role = 'assistant', content = {}, tool_calls = { { id = 'c1', type = 'function', ['function'] = { name = 'lookup', arguments = '{}' } } } },
        { role = 'tool', tool_call_id = 'c1', content = 'result' } } }
    local p = core.read_request(tbl, H(), cfg())
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(scan(p).contents[1].prompt, 'hello AIRSIBM-MARKER\nresult')
    local r = core.read_reply({ id = 'r', object = 'chat.completion', model = 'gpt-test', choices = {} }, 200, H(), carry(), cfg())
    t.eq(r.route, 'pass', r.refuse and r.refuse.message)
    t.eq(r.note, 'an empty reply passes')
    local e = core.read_request({ model = 'gpt-test', messages = { {}, { role = 'user', content = { {}, { type = 'text', text = 'q' } } } } }, H(), cfg())
    t.eq(e.route, 'scan', e.refuse and e.refuse.message)
    t.eq(scan(e).contents[1].prompt, '{}\nq', 'an empty message reads as an empty object, an empty part as its JSON')
    t.eq(core.judge(200, { action = 'allow', prompt_detected = {}, tool_detected = {} }).outcome, 'allow')
end

-- Another API's request (embeddings, Anthropic Messages, Gemini) is refused as an endpoint these steps don't read: HTTP
-- 403, an OpenAI-style error, and its reply the same way. Read as chat, an Anthropic Messages body would be scanned without
-- its top-level system.
function S.another_apis_request_is_an_endpoint_it_does_not_read()
    local msg = 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.'
    for _, b in ipairs({
        '{"model":"text-embedding-3-small","input":"AIRSIBM-MARKER"}',
        '{"model":"m","prompt":"AIRSIBM-MARKER"}',
        '{"model":"msg-model","max_tokens":64,"system":"SYSTEM AIRSIBM-MARKER","messages":[{"role":"user","content":"hi"}]}',
        '{"anthropic_version":"bedrock-2023-05-31","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}',
        '{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}',
        '{}',
    }) do
        local p = core.read_request(b, H(), cfg({ scanMessageRoles = 'system' }))
        t.eq(p.route, 'refuse', b)
        t.eq(p.format, 'unknown', b)
        t.eq(p.refuse.message, msg, b)
    end
    local p = core.read_request('{"model":"e","input":"x","stream":true}', H(), cfg({ blockStatus = '200' }))
    local d = core.decide(p, nil, cfg({ blockStatus = '200' }))
    t.eq(d.refusal.status, 403, 'whatever blockStatus says')
    t.eq(d.refusal.streaming, false, 'or the body asks for a stream')
    t.eq(d.refusal.headers['Content-Type'], 'application/json')
    t.eq(d.refusal.headers['x-airs-blocked'], 'true')
    t.eq(d.refusal.headers['x-airs-kind'], 'refused')
    t.eq(json.decode(d.refusal.body).error, { message = msg, type = 'prisma_airs_refused', param = json.null, code = 'prisma_airs_refused' })
    t.eq(json.decode(core.log_line(p, d, nil)).format, 'unknown')
    t.eq(d.carry.format, 'unknown')
    t.eq(core.read_request('{"model":"e","input":"x"}', H(), core.settings({})).format, 'unknown', 'a configuration refusal in its shape too')
    -- its reply is refused whatever its status (a request record that says another API, as monitor mode leaves it)
    local rmsg = 'Prisma AIRS could not inspect this response (an endpoint it does not read), so it was withheld.'
    local rr = core.read_reply('{"error":"x"}', 500, H(), carry({ format = 'unknown' }), cfg())
    t.eq(rr.refuse.message, rmsg)
    t.eq(core.decide(rr, nil, cfg()).refusal.status, 403)
    t.eq(core.read_request('{"model":"m","messages":[{"role":"user","content":"q"}],"input":"x"}', H(), cfg()).format, 'openai-chat',
         'a body with messages and none of those members is read as chat')
end

-- A chat body with a top-level system (or anthropic_version) member is another API's request. It is refused whatever
-- onScanError or failOpen say: were it a gap that onScanError=allow lets through, a client could turn both scans off by
-- adding one member.
function S.another_apis_request_is_refused_whatever_onScanError_and_failOpen_say()
    local open = cfg({ onScanError = 'allow', failOpen = 'true' })
    local msg = 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.'
    for _, b in ipairs({
        '{"model":"m","max_tokens":64,"system":"","messages":[{"role":"user","content":"AIRSIBM-MARKER card 4111 1111 1111 1111"}]}',
        '{"model":"m","anthropic_version":"x","messages":[{"role":"user","content":"AIRSIBM-MARKER"}]}',
        '{"model":"text-embedding-3-small","input":"AIRSIBM-MARKER"}',
        '{"model":"e","input":"x","input":"y"}',
    }) do
        local p = core.read_request(b, H(), open)
        t.eq(p.route, 'refuse', b)
        t.eq(p.refuse.kind, 'refused', b)
        t.eq(p.refuse.message, msg, b)
        local d = core.decide(p, nil, open)
        t.eq(d.action, 'refuse', b)
        t.eq(d.refusal.status, 403, b)
        t.eq(d.carry.answered, true, b)
    end
    -- the reply leg: a request record that says another API (as a monitor-mode request leaves it) is refused too
    local rmsg = 'Prisma AIRS could not inspect this response (an endpoint it does not read), so it was withheld.'
    for _, st in ipairs({ 200, 500 }) do
        local r = core.read_reply('{"object":"list","data":[{"embedding":[0.1]}]}', st, H(), carry({ format = 'unknown' }), open)
        t.eq(r.route, 'refuse', tostring(st))
        t.eq(r.refuse.message, rmsg, tostring(st))
        local d = core.decide(r, nil, open)
        t.eq(d.action, 'refuse', tostring(st))
        t.eq(d.refusal.status, 403, tostring(st))
    end
    -- monitor mode still changes nothing: logged as the refusal it would have been
    local mon = cfg({ enforcementMode = 'monitor', onScanError = 'allow' })
    local m = core.decide(core.read_request('{"model":"m","system":"","messages":[{"role":"user","content":"q"}]}', H(), mon), nil, mon)
    t.eq(m.action, 'pass')
    t.eq(m.outcome, 'gap_unenforced')
end

-- An SDK in stream mode shows nothing of a plain JSON refusal. A body with duplicate keys is parsed all the same (the later
-- of two members wins, as JSON.parse keeps it), so a "stream": true request with one is refused as the client's stream,
-- naming its model. Any other body that can't be decoded (not JSON, not UTF-8, nested too deeply) is refused as plain JSON:
-- reading it a second time only for the refusal's shape costs a pass over the whole body, and "stream": true found anywhere
-- in its text need not be the top level's.
function S.a_stream_request_that_cannot_be_decoded_is_refused_as_a_stream()
    for _, c in ipairs({
        { '{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"q"}],"stream":true}', 'gpt-test' },
        { '{"model":"gpt-x","stream":false,"messages":[{"role":"user","content":"q"}],"Model":"m2","stream":true}', 'gpt-x' },
    }) do
        local p = core.read_request(c[1], H(), cfg())
        t.eq(p.stream, 'body', c[1])
        local d = core.decide(p, nil, cfg())
        t.eq(d.refusal.headers['Content-Type'], 'text/event-stream', c[1])
        local first = json.decode(d.refusal.body:match('^data: ([^\n]*)'))
        t.eq(first.model, c[2], c[1])
        t.eq(first.choices[1].delta.content, 'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.', c[1])
    end
    local deep = string.rep('[', 70) .. string.rep(']', 70)
    for _, c in ipairs({
        { '{"model":"gpt-test","stream":true,"messages":[}', 'its body is not JSON' },
        { '{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"caf\233"}]}', 'its body is not UTF-8' },
        { '{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":' .. deep .. '}]}', 'it is nested too deeply' },
        { '{"model":"gpt-test","tools":[{"type":"function","function":{"name":"f","parameters":{"x":' .. string.rep('{"a":', 70) .. '{"stream":true}' ..
          string.rep('}', 70) .. '}}}],"messages":[{"role":"user","content":"q"}]}', 'it is nested too deeply' },
    }) do
        local p = core.read_request(c[1], H(), cfg())
        t.eq(p.stream, 'none', c[1])
        local d = core.decide(p, nil, cfg())
        t.eq(d.refusal.headers['Content-Type'], 'application/json', c[1])
        local b = json.decode(d.refusal.body)
        t.eq(b.model, 'prisma-airs', c[1])
        t.eq(b.choices[1].message.content, 'Prisma AIRS could not inspect this request (' .. c[2] .. '), so it was not forwarded.', c[1])
    end
    local w = core.read_request('{"model":"e","stream":true,"input":"x","input":"y"}', H(), cfg())
    t.eq(w.refuse.message, 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.',
         'another API\'s request is that before it is a body with duplicate keys')
    local inner = 'q'
    for _ = 1, 70 do inner = { inner } end
    local pt = core.read_request({ model = 'gpt-test', stream = true, messages = { { role = 'user', content = inner } } }, H(), cfg())
    t.eq(pt.refuse.message, 'Prisma AIRS could not inspect this request (it is nested too deeply), so it was not forwarded.')
    t.eq(pt.stream, 'body', 'a table nested too deeply still names its stream')
    t.eq(pt.bodyModel, 'gpt-test')
end

-- Prisma AIRS counts its limits in UTF-8 bytes (measured in December 2026): 100 for app_user, app_name and ai_model, and
-- 2,097,152 for each content field. The agent fields are held to 100 here too. A user or agent id over the limit, or with
-- control characters, is left out; a model's name and an agent version are cut.
local E, HAN, FACE = '\195\169', '\228\184\173', '\240\159\152\128'    -- a letter of two bytes, of three, of four
local BAD = '\239\191\189'                                             -- U+FFFD, which a byte that is not UTF-8 is sent as
local function ask(headers, extra, settings) return core.read_request(body({ { role = 'user', content = 'q' } }, extra), H(headers), cfg(settings)) end

function S.app_user_is_held_to_100_utf8_bytes()
    local function user(v) return scan(ask({ ['x-user-id'] = v })).metadata.app_user end
    t.eq(user(string.rep('u', 100)), string.rep('u', 100))
    t.eq(user(string.rep(E, 50)), string.rep(E, 50), '50 characters, 100 bytes')
    t.eq(user(string.rep(E, 51)), 'datapower-nano', '51 characters, 102 bytes')
    t.eq(user(string.rep('a', 99) .. E), 'datapower-nano', '100 characters, 101 bytes')
    t.eq(user(string.rep(HAN, 34)), 'datapower-nano', '34 characters, 102 bytes')
    t.eq(user(string.rep('\255', 33)), string.rep(BAD, 33), '33 bytes that are not UTF-8, sent as 99')
    t.eq(user(string.rep('\255', 34)), 'datapower-nano', '34 of them, 102 bytes as they would be sent')
    t.eq(user('Ada Lovelace'), 'Ada Lovelace')
    for _, v in ipairs({ 'ada\1', 'ada\tlovelace', 'ada\nlovelace', 'ada\127', '\0ada' }) do
        t.eq(user(v), 'datapower-nano', 'a control character: ' .. string.format('%q', v))
    end
end

function S.ai_model_is_cut_to_100_utf8_bytes_where_a_character_ends()
    local function model(v) return scan(ask({}, { model = v })).metadata.ai_model end
    t.eq(model(string.rep('m', 100)), string.rep('m', 100))
    t.eq(model(string.rep('m', 101)), string.rep('m', 100))
    t.eq(model(string.rep(E, 60)), string.rep(E, 50))
    t.eq(model(string.rep(HAN, 40)), string.rep(HAN, 33), '99 bytes: the 34th character would end past 100')
    t.eq(model('m' .. string.rep(HAN, 40)), 'm' .. string.rep(HAN, 33))
    t.eq(model(string.rep(FACE, 30)), string.rep(FACE, 25))
    local tp = core.read_request({ model = string.rep('\255', 40), messages = { { role = 'user', content = 'q' } } }, H(), cfg())
    t.eq(scan(tp).metadata.ai_model, string.rep(BAD, 33), 'a table Nano parsed, with bytes that are not UTF-8: 99 bytes as sent')
end

function S.agent_names_are_held_to_100_utf8_bytes()
    local function agent(h, settings) return scan(ask(h, nil, settings)).metadata.agent_meta end
    t.eq(agent({ ['X-Agent-ID'] = string.rep(E, 50) }), { agent_id = string.rep(E, 50) })
    t.eq(agent({ ['X-Agent-ID'] = string.rep(E, 51) }), nil, '51 characters, 102 bytes')
    t.eq(agent({ ['X-Agent-ID'] = 'agent\1' }), nil, 'a control character')
    t.eq(agent({ ['x-claude-code-agent-id'] = string.rep(E, 51) }), nil)
    t.eq(agent({}, { agentId = string.rep(E, 51), agentVersion = '1' }), nil, 'the setting too')
    t.eq(agent({}, { agentId = 'agent-7', agentVersion = string.rep(E, 60) }), { agent_id = 'agent-7', agent_version = string.rep(E, 50) })
end

function S.the_reply_leg_sends_the_request_legs_names()
    local p = ask({ ['x-user-id'] = string.rep(E, 50), ['X-Agent-ID'] = 'agent-7' }, { model = string.rep(E, 60) }, { agentVersion = '2' })
    local d = core.decide(p, core.judge(200, '{"action":"allow"}'), cfg({ agentVersion = '2' }))
    local r = core.read_reply(reply('a'), 200, H(), json.decode(json.encode(d.carry)), cfg({ agentVersion = '2' }))
    t.eq(scan(r).metadata, scan(p).metadata)
    t.eq(scan(r).metadata.ai_model, string.rep(E, 50))
end

-- The refusal names the request's model, and so does the record for the reply step, both as ASCII JSON: uncut, a 10 MB
-- model name of two-byte letters would make a refusal stream of 59 MB.
function S.a_long_model_name_is_cut_in_the_refusal_and_in_the_record_too()
    local raw = '{"model":"' .. string.rep(E, 1000000) .. '","stream":true,"messages":[{"role":"user","content":"q"}]}'
    local d = core.decide(core.read_request(raw, H(), cfg()), core.judge(200, '{"action":"block"}'), cfg())
    t.eq(json.decode(d.refusal.body:match('^data: ([^\n]*)')).model, string.rep(E, 50))
    t.ok(#d.refusal.body < 4000, 'the refusal is ' .. #d.refusal.body .. ' bytes')
    t.ok(#json.encode(d.carry) < 4000, 'the record is ' .. #json.encode(d.carry) .. ' bytes')
end

-- maxScanChars counts characters and goes up to 2,097,152, so text past ASCII can be within it and over Prisma AIRS's
-- limit of 2,097,152 UTF-8 bytes for each field, which Prisma AIRS refuses with HTTP 400. The same rules as for
-- maxScanChars: refused, or cut with truncationFailClosed false (a prompt's newest part, a reply's first).
function S.each_content_field_stays_within_2097152_utf8_bytes()
    local long = string.rep(E, 1100000)                                -- 1,100,000 characters, 2,200,000 bytes
    local function req(content) return '{"model":"m","messages":[{"role":"user","content":"' .. content .. '"}]}' end
    local function rep(content) return '{"choices":[{"index":0,"message":{"role":"assistant","content":"' .. content .. '"}}]}' end
    local whole, cut = cfg({ maxScanChars = '2097152' }), cfg({ maxScanChars = '2097152', truncationFailClosed = 'false' })
    local p = core.read_request(req(long), H(), whole)
    t.eq(p.route, 'refuse')
    t.eq(p.refuse, { kind = 'refused', message = 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.' })
    t.eq(p.scanBody, nil)
    t.eq(core.read_request(req(string.rep(E, 1048576)), H(), whole).route, 'scan', 'exactly 2,097,152 bytes')
    local c = core.read_request(req('old' .. long .. 'n'), H(), cut)
    t.eq(c.route, 'scan', c.refuse and c.refuse.message)
    t.ok(scan(c).contents[1].prompt == string.rep(E, 1048575) .. 'n', 'the newest characters that fit, none cut in two')
    t.eq(c.note, 'scanned the newest 1048576 characters')
    t.eq(c.chars, 1048576)
    t.eq(c.segments.cut, true, 'nothing is masked')
    local r = core.read_reply(rep(long), 200, H(), carry(), whole)
    t.eq(r.refuse and r.refuse.message, 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
    local rc = core.read_reply(rep('n' .. long), 200, H(), carry({ promptContext = 'old' .. long .. 'n' }), cut)
    t.eq(rc.route, 'scan', rc.refuse and rc.refuse.message)
    t.ok(scan(rc).contents[1].response == 'n' .. string.rep(E, 1048575), 'the first characters that fit')
    t.eq(rc.note, 'scanned the first 1048576 characters')
    t.ok(scan(rc).contents[1].prompt == string.rep(E, 1048575) .. 'n', 'the prompt sent as context is cut to its newest part')
end

local function b64(s)
    local abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    local out = {}
    for i = 1, #s, 3 do
        local a, b, c = s:byte(i, i + 2)
        local n = a * 65536 + (b or 0) * 256 + (c or 0)
        local function digit(k) local d = math.floor(n / 64 ^ k) % 64 + 1; return abc:sub(d, d) end
        out[#out + 1] = digit(3) .. digit(2) .. (b and digit(1) or '=') .. (c and digit(0) or '=')
    end
    return table.concat(out)
end

-- An Office file's media type holds the word xml (application/vnd.openxmlformats-officedocument...), but the file is a zip
-- archive: its bytes are left out of the scan, not read as Latin-1 text.
function S.office_files_are_binary()
    local zip = b64('PK\3\4' .. string.rep('\195', 150000))
    for _, ty in ipairs({ 'wordprocessingml.document', 'spreadsheetml.sheet', 'presentationml.presentation' }) do
        local head = 'data:application/vnd.openxmlformats-officedocument.' .. ty .. ';base64,'
        local kind, text = core.bytes_rule(head .. zip)
        t.eq(kind, 'text')
        t.ok(text == head .. '<binary, ' .. #zip .. ' characters>', ty .. ': ' .. #text .. ' characters')
        local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'text', text = 'summarise' },
            { type = 'file', file = { filename = 'a.docx', file_data = head .. zip } } }) } }), H(), cfg())
        t.eq(p.route, 'scan', p.refuse and p.refuse.message)
        t.has(p.note, 'left out of the scan: 1 binary payload')
    end
end

function S.text_media_types_are_judged_on_the_whole_subtype()
    local latin1 = b64('caf\233 AIRSIBM-MARKER')                     -- not UTF-8: read as Latin-1 only when the type is text
    for _, ty in ipairs({ 'text/plain', 'text/x-anything', 'application/json', 'application/ld+json', 'image/svg+xml', 'image/svg', 'application/xml',
                          'application/xml-dtd', 'application/xml-external-parsed-entity', 'application/xhtml+xml', 'application/yaml', 'application/x-yaml',
                          'application/csv', 'application/x-csv', 'application/x-json', 'application/jsonl', 'application/jsonlines', 'application/x-ndjson',
                          'application/json-seq', 'application/javascript', 'application/x-javascript', 'application/ecmascript', 'application/x-sh',
                          'application/x-python', 'application/x-www-form-urlencoded', 'application/sql', 'application/graphql', 'application/toml', 'Application/JSON' }) do
        local s = 'data:' .. ty .. ';base64,'
        t.eq(select(2, core.bytes_rule(s .. latin1)), s .. 'caf\195\169 AIRSIBM-MARKER', ty)
    end
    for _, ty in ipairs({ 'application/octet-stream', 'application/pdf', 'application/vnd.ms-excel', 'application/vnd.xmlpackage', 'application/xmlfoo',
                          'application/jsonfoo', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/x-x-json', 'image/png' }) do
        local s = 'data:' .. ty .. ';base64,' .. latin1
        t.eq(select(2, core.bytes_rule(s)), s, ty .. ': scanned as written')
    end
    local utf8 = 'data:application/octet-stream;base64,'
    t.eq(select(2, core.bytes_rule(utf8 .. b64('caf\195\169'))), utf8 .. 'caf\195\169', 'bytes that are UTF-8 are text whatever the type')
end

-- A pattern such as '=+$' starts again at every '=' of a run that text follows, so its time grows with the square of the
-- run: 3 s of CPU for a data URI with 40,000 of them and one letter. Base64 is read in one pass.
function S.base64_with_a_long_run_of_padding_is_read_in_linear_time()
    local s = 'data:image/png;base64,' .. string.rep('=', 60000) .. 'A'
    local t0 = os.clock()
    local kind, text = core.bytes_rule(s)
    local dt = os.clock() - t0
    t.ok(dt < 0.25, string.format('%d characters took %.2f s of CPU', #s, dt))
    t.eq(kind, 'text')
    t.ok(text == s, 'not base64, so it is scanned as written')
    local head = 'data:application/octet-stream;base64,'
    t.eq(select(2, core.bytes_rule(head .. 'QUJD\nRA=\r\n=')), head .. 'ABCD', 'line breaks are ignored')
    t.eq(select(2, core.bytes_rule(head .. 'QU JD\nRA==')), head .. 'ABCD\nQU JD\nRA==', 'so are spaces, but what has them between its letters can be words')
    t.eq(select(2, core.bytes_rule(head .. 'QUJD' .. string.rep('=', 60000))), head .. 'ABC', 'padding at the end, however long')
    t.eq(select(2, core.bytes_rule(head .. 'QU=JD')), head .. 'QU=JD', 'padding inside is not base64')
    t.eq(select(2, core.bytes_rule(head .. 'QUJD-_')), head .. 'QUJD-_', 'URL-safe base64 whose bytes are not UTF-8')
end

-- The memory a read takes, in MB, with nothing freed while it runs.
local function allocated(fn)
    collectgarbage('collect'); collectgarbage('collect')
    local before = collectgarbage('count')
    collectgarbage('stop')
    local ok, r = pcall(fn)
    local mb = (collectgarbage('count') - before) / 1024
    collectgarbage('restart')
    if not ok then error(r, 0) end
    return r, mb
end

-- 10 MB can hold 3.4 million empty objects, which would take 1 GB. A body stops being read at its 100,001st value, on
-- either leg, whichever way Nano hands it over.
function S.a_body_of_many_small_values_is_refused_before_it_takes_the_gateways_memory()
    local msg = 'Prisma AIRS could not inspect this request (it has too many JSON values), so it was not forwarded.'
    local function req(list) return '{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"metadata":{"x":[' .. list .. ']}}' end
    for _, unit in ipairs({ '{}', '""', '1', 'true' }) do
        local raw = req(string.rep(unit .. ',', math.floor(10000000 / (#unit + 1))) .. unit)
        local p, mb = allocated(function() return core.read_request(raw, H(), cfg()) end)
        t.eq(p.refuse and p.refuse.message, msg, unit)
        t.ok(mb < 64, string.format('10 MB of %s took %.0f MB', unit, mb))
    end
    local raw = req(string.rep('{},', 200000) .. '{}')
    t.eq(core.read_request(raw, H(), cfg({ onScanError = 'allow' })).route, 'pass', 'onScanError=allow lets it pass, as any body that can\'t be read')
    local r = core.read_reply('{"choices":[{"index":0,"message":{"content":"x"},"logprobs":{"content":[' .. string.rep('{},', 100000) .. '{}]}}]}', 200, H(), carry(), cfg())
    t.eq(r.refuse and r.refuse.message, 'Prisma AIRS could not inspect this response (it has too many JSON values), so it was withheld.')
    local many = {}
    for i = 1, 100000 do many[i] = {} end
    local tp = core.read_request({ model = 'gpt-test', messages = { { role = 'user', content = 'q' } }, metadata = { x = many } }, H(), cfg())
    t.eq(tp.refuse and tp.refuse.message, msg, 'a table Nano parsed')
end

-- An inline image is decoded a piece at a time: a table entry per byte would take 120 MB for 10 MB of base64.
function S.a_large_inline_image_is_decoded_in_little_memory()
    local s = 'data:image/png;base64,' .. string.rep('iVBORw0KGgoAAAANSUhEUgAA', 400000)
    local text, mb = allocated(function() return (select(2, core.bytes_rule(s))) end)
    t.eq(text, 'data:image/png;base64,<binary, 9600000 characters>')
    t.ok(mb < 48, string.format('%d characters of base64 took %.0f MB', #s, mb))
end

-- ---- members the reader has no name for: read as their JSON, never dropped ------------------------------------------

local function parts(x) return '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"hello"},' .. x .. ']}]}' end
local function prompt_of(raw, settings)
    local p = core.read_request(raw, H(), cfg(settings))
    return p.scanBody and scan(p).contents[1].prompt or (p.refuse and p.refuse.message or p.note), p
end

function S.a_text_part_whose_text_is_not_a_string_is_read_as_its_json()
    for _, x in ipairs({ '{"type":"text","text":4111111111111111}', '{"type":"text","text":{"value":"AIRSIBM-MARKER"}}', '{"type":"text","text":["AIRSIBM-MARKER"]}',
                         '{"type":"guarded_text","guarded_text":{"text":"AIRSIBM-MARKER"}}', '{"type":"text","content":"AIRSIBM-MARKER"}',
                         '{"type":"refusal","refusal":4111111111111111}', '{"type":"text","text":false}', '{"type":"text","other":4111111111111111}',
                         '{"type":"text","cache_control":"AIRSIBM-MARKER"}',
                         '{"type":"input_text","4111-1111-1111-1111":null}', '{"type":"text","a name that is AIRSIBM-MARKER":""}' }) do
        t.eq(prompt_of(parts(x)), 'hello\n' .. x, x)
        local r = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":[' .. x .. ']}}]}', 200, H(), carry(), cfg())
        t.eq(r.scanBody and scan(r).contents[1].response, x, 'the reply leg too: ' .. x)
    end
    -- a part with a string text: what else it holds
    t.eq(prompt_of(parts('{"type":"text","text":"hi","annotations":[{"t":"AIRSIBM-MARKER"}],"refusal":null}')), 'hello\nhi\n{"annotations":[{"t":"AIRSIBM-MARKER"}]}')
    t.eq(prompt_of(parts('{"type":"text","text":"hi","refusal":"no"}')), 'hello\nhi\nno')
    -- a part that holds nothing adds nothing
    for _, x in ipairs({ '{"type":"text"}', '{"type":"text","text":null}', '{"type":"text","text":""}', '{"type":"text","text":"  ","x":[],"y":{},"z":null}' }) do
        t.eq(prompt_of(parts(x)), 'hello', x)
        t.eq((prompt_of('{"messages":[{"role":"user","content":[' .. x .. ']}]}')),
             'Prisma AIRS found nothing it could inspect in this request, so it was not forwarded.', x)
    end
end

function S.a_text_part_can_give_a_document_by_reference_too()
    local function msg(what) return 'Prisma AIRS could not inspect this request (it gives a document by reference: ' .. what .. '), so it was not forwarded.' end
    for _, c in ipairs({
        { '{"type":"input_text","file_id":"file-abc"}', 'a file id' },
        { '{"type":"text","text":"hi","file_url":"https://x.test/a.pdf"}', 'a file URL' },
        { '{"type":"text","text":{"value":"x"},"file":{"file_id":"file-abc"}}', 'a file id' },
        { '{"type":"text","file_data":"https://x.test/a.pdf"}', 'a file URL' },
        { '{"type":"text","document_url":"https://x.test/a.pdf"}', 'a document URL' },
        { '{"type":"text","source":{"type":"url","url":"https://x.test/a.pdf"}}', 'a document URL' },
    }) do
        for _, extra in ipairs({ {}, { onScanError = 'allow', failOpen = 'true' } }) do t.eq((prompt_of(parts(c[1]), extra)), msg(c[2]), c[1]) end
        t.has((prompt_of(parts(c[1]), { allowDocumentReferences = 'true' })), 'abc' == c[1]:match('abc') and 'file-abc' or 'https://x.test/a.pdf', c[1])
    end
    t.eq((prompt_of(parts('{"type":"text","text":"hi","file_id":null,"document_url":""}'))), 'hello\nhi', 'nothing given')
end

-- A message in a scanned role: every member but its role and its ids.
function S.every_member_of_a_scanned_message_is_read()
    local function msg(x) return '{"model":"m","messages":[{"role":"user","content":"hello"},' .. x .. ']}' end
    for _, c in ipairs({
        { '{"role":"user","content":"hi","tool_calls":[{"function":{"name":"f","arguments":"AIRSIBM-MARKER"}}]}', 'hi\n{"tool_calls":[{"function":{"name":"f","arguments":"AIRSIBM-MARKER"}}]}' },
        { '{"role":"user","name":{"x":"AIRSIBM-MARKER"},"content":"hi"}', 'hi\n{"name":{"x":"AIRSIBM-MARKER"}}' },
        { '{"role":"user","content":"hi","refusal":"AIRSIBM-MARKER","note":["a",1,true]}', 'hi\n{"refusal":"AIRSIBM-MARKER","note":["a",1,true]}' },
        { '{"role":"tool","tool_call_id":"call_1","id":"msg_1","content":"result"}', 'result' },
        { '{"role":"user","content":"hi","x":null,"y":"","z":[null,""],"w":{}}', 'hi' },
    }) do t.eq((prompt_of(msg(c[1]))), 'hello\n' .. c[2], c[1]) end
    local said = msg('{"role":"assistant","content":"x","reasoning_content":"AIRSIBM-MARKER","tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]}')
    t.eq((prompt_of(said)), 'hello', 'an assistant turn is read only when scanMessageRoles lists it')
    t.eq((prompt_of(said, { scanMessageRoles = 'assistant' })), 'hello\nx\ntool f: {}\n{"reasoning_content":"AIRSIBM-MARKER"}')
end

-- A reply: every member of the body, of a choice and of its message that holds something, as JSON where the reader has no
-- name for it or finds another type than it knows. What carries no model text is skipped.
function S.every_member_of_a_reply_is_read()
    local function m(x) return '{"choices":[{"index":0,"message":{"role":"assistant",' .. x .. '},"finish_reason":"stop"}]}' end
    for _, c in ipairs({
        { m('"content":null,"reasoning_details":[{"type":"reasoning.text","text":"AIRSIBM-MARKER"}]'), '{"reasoning_details":[{"type":"reasoning.text","text":"AIRSIBM-MARKER"}]}' },
        { m('"content":"ok","reasoning_content":[{"text":"AIRSIBM-MARKER"}]'), 'ok\n{"reasoning_content":[{"text":"AIRSIBM-MARKER"}]}' },
        { m('"content":"ok","reasoning":{"text":"AIRSIBM-MARKER"}'), 'ok\n{"reasoning":{"text":"AIRSIBM-MARKER"}}' },
        { m('"content":"ok","thinking":"AIRSIBM-MARKER"'), 'ok\n{"thinking":"AIRSIBM-MARKER"}' },
        { m('"content":"ok","images":[{"image_url":{"url":"https://x.test/AIRSIBM-MARKER"}}]'), 'ok\n{"images":[{"image_url":{"url":"https://x.test/AIRSIBM-MARKER"}}]}' },
        { m('"content":"ok","refusal":["AIRSIBM-MARKER"]'), 'ok\n{"refusal":["AIRSIBM-MARKER"]}' },
        { m('"content":"ok","annotations":{"url":"AIRSIBM-MARKER"}'), 'ok\n{"annotations":{"url":"AIRSIBM-MARKER"}}' },
        { m('"content":"ok","context":[{"url":"AIRSIBM-MARKER"}]'), 'ok\n{"context":[{"url":"AIRSIBM-MARKER"}]}' },
        { m('"content":"ok","tool_calls":{"function":{"name":"f","arguments":"AIRSIBM-MARKER"}}'), 'ok\n{"tool_calls":{"function":{"name":"f","arguments":"AIRSIBM-MARKER"}}}' },
        { m('"content":"ok","function_call":"AIRSIBM-MARKER"'), 'ok\n{"function_call":"AIRSIBM-MARKER"}' },
        { m('"content":"ok","name":"AIRSIBM-MARKER"'), 'ok\n{"name":"AIRSIBM-MARKER"}' },
        -- a tool call in another shape, and what a known one holds besides its name and arguments
        { m('"content":null,"tool_calls":[{"id":"c1","type":"function","function":"AIRSIBM-MARKER"}]'), '{"function":"AIRSIBM-MARKER"}' },
        { m('"content":null,"tool_calls":[{"name":"f","arguments":"AIRSIBM-MARKER"}]'), '{"name":"f","arguments":"AIRSIBM-MARKER"}' },
        { m('"content":null,"tool_calls":["AIRSIBM-MARKER",null]'), '"AIRSIBM-MARKER"' },
        { m('"content":null,"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"f","arguments":"{}","note":"AIRSIBM-MARKER"},"extra":{"a":"b"}}]'),
          'tool f: {}\n{"note":"AIRSIBM-MARKER"}\n{"extra":{"a":"b"}}' },
        -- a message that is not an object, and a choice with a delta or a text
        { '{"choices":[{"index":0,"message":"AIRSIBM-MARKER"}]}', '{"message":"AIRSIBM-MARKER"}' },
        { '{"choices":[{"index":0,"message":["AIRSIBM-MARKER"]}]}', '{"message":["AIRSIBM-MARKER"]}' },
        { '{"choices":[{"index":0,"delta":{"content":"AIRSIBM-MARKER"}}]}', '{"delta":{"content":"AIRSIBM-MARKER"}}' },
        { '{"choices":[{"index":0,"text":"AIRSIBM-MARKER"}]}', 'AIRSIBM-MARKER' },
        { '{"choices":[{"index":0,"text":["AIRSIBM-MARKER"],"other":"x"}]}', '{"text":["AIRSIBM-MARKER"],"other":"x"}' },
        -- the body's own members
        { '{"citations":["https://x.test/AIRSIBM-MARKER"],"choices":[{"message":{"content":"ok"}}]}', 'ok\n{"citations":["https://x.test/AIRSIBM-MARKER"]}' },
        { '{"choices":[],"output_text":"AIRSIBM-MARKER"}', '{"output_text":"AIRSIBM-MARKER"}' },
        { '{"error":{"message":"AIRSIBM-MARKER"},"choices":[]}', '{"error":{"message":"AIRSIBM-MARKER"}}' },
    }) do
        local p = core.read_reply(c[1], 200, H(), carry(), cfg())
        t.eq(p.scanBody and scan(p).contents[1].response or p.note, c[2], c[1])
    end
    -- what carries no model text
    local quiet = core.read_reply('{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m","service_tier":"default","system_fingerprint":"fp",' ..
        '"usage":{"total_tokens":2},"prompt_filter_results":[{"prompt_index":0}],"choices":[{"index":0,"finish_reason":"stop","content_filter_results":{"hate":{"filtered":false}},' ..
        '"logprobs":{"content":[{"token":"ok"}]},"message":{"role":"assistant","id":"msg_1","content":"ok","refusal":null,"annotations":[],"tool_calls":[],"audio":null}}]}',
        200, H(), carry(), cfg())
    t.eq(scan(quiet).contents[1].response, 'ok')
    t.eq(quiet.segments.fixed, true, 'log probabilities are not scanned: they repeat the text, which is then never masked')
    local case = core.read_reply(m('"content":"ok","Reasoning_Content":"AIRSIBM-MARKER"'), 200, H(), carry(), cfg())
    t.eq(case.refuse and case.refuse.message, 'Prisma AIRS could not inspect this response (a member name differs only in letter case: Reasoning_Content), so it was withheld.')
end

-- Names that carry no text of the client's or the model's, where a backend puts them. In another place they are members like
-- any other.
function S.a_backends_notes_and_the_requests_settings_sent_back_are_skipped()
    local function reply(m, ch, b) return '{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"' .. m .. '}' .. ch .. '}]' .. b .. '}' end
    local choice = ',"native_finish_reason":"AIRSIBM-MARKER","stop_reason":"AIRSIBM-MARKER","content_filter_offsets":{"a":"AIRSIBM-MARKER"}'
    local top = ',"request_id":"AIRSIBM-MARKER","routing":{"a":"AIRSIBM-MARKER"},"provider":"AIRSIBM-MARKER","x_groq":{"id":"AIRSIBM-MARKER"},' ..
        '"tool_choice":"AIRSIBM-MARKER","tools":[{"type":"function","function":{"name":"AIRSIBM-MARKER"}}],"response_format":{"type":"AIRSIBM-MARKER"},"metadata":{"a":"AIRSIBM-MARKER"}'
    t.eq(scan(core.read_reply(reply('', choice, top), 200, H(), carry(), cfg())).contents[1].response, 'ok')
    t.eq(scan(core.read_reply(reply(',"provider":"AIRSIBM-MARKER"', ',"metadata":{"a":"AIRSIBM-MARKER"}', ',"stop_reason":"AIRSIBM-MARKER"'), 200, H(), carry(), cfg())).contents[1].response,
         'ok\n{"provider":"AIRSIBM-MARKER"}\n{"metadata":{"a":"AIRSIBM-MARKER"}}\n{"stop_reason":"AIRSIBM-MARKER"}')
    local cached = '"cache_control":{"type":"ephemeral"}'
    t.eq((prompt_of('{"messages":[{"role":"user","content":[{"type":"text","text":"hello",' .. cached .. '}],' .. cached .. '}]}')), 'hello')
    t.eq((prompt_of('{"messages":[{"role":"assistant","content":"x","tool_call_id":"AIRSIBM-MARKER",' .. cached .. '}]}', { scanMessageRoles = 'assistant' })),
         'x\n{"tool_call_id":"AIRSIBM-MARKER"}', 'only a tool result has a tool_call_id')
end

-- What the scan holds when the member x stands beside an "ok": in a reply's message, its choice and the body, and in a user's
-- message and a text part of one.
local function beside(x)
    local got = {}
    for place = 1, 3 do
        local at = { '', '', '' }
        at[place] = ',' .. x
        local raw = '{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"' .. at[1] .. '}' .. at[2] .. '}]' .. at[3] .. '}'
        got[place] = scan(core.read_reply(raw, 200, H(), carry(), cfg())).contents[1].response
    end
    got[4] = prompt_of('{"messages":[{"role":"user","content":"ok",' .. x .. '}]}')
    got[5] = prompt_of('{"messages":[{"role":"user","content":[{"type":"text","text":"ok",' .. x .. '}]}]}')
    return got
end

-- Counters and flags are no text: a member the reader has no name for that holds nothing else stays out of the scan, unless a
-- name in it, or its own, is more than one plain word.
function S.counters_and_flags_add_nothing_to_the_scan()
    for _, x in ipairs({ '"timings":{"prompt_n":5,"predicted_ms":12.5}', '"cached":true', '"x":[1,[2,null],{"a":false,"b":" ","c":{},"d":[]}]',
                         '"tool_usage":{"image_gen":{"input_tokens":0,"output_tokens":0},"web_search":{"num_requests":0}}', '"amazon-bedrock-x.y:z$1":1', '"@type":1' }) do
        for i, text in ipairs(beside(x)) do t.eq(text, 'ok', i .. ': ' .. x) end
    end
    for _, x in ipairs({ '"timings":{"prompt_n":5,"note":"AIRSIBM-MARKER"}', '"x":{"the AIRSIBM-MARKER":1}', '"the AIRSIBM-MARKER":1', '"the AIRSIBM-MARKER":null',
                         '"x":[{"y":{"the AIRSIBM-MARKER":false}}]', '"' .. string.rep('a', 65) .. '":1', '"caf\195\169":1', '"":1' }) do
        for i, text in ipairs(beside(x)) do t.eq(text, 'ok\n{' .. x .. '}', i .. ': ' .. x) end
    end
    -- the same in a member that should hold text
    for _, v in ipairs({ '5', 'true', 'false', '[1,[2,null],""]', '4111111111111112' }) do
        for _, k in ipairs({ 'refusal', 'reasoning', 'reasoning_content', 'audio', 'annotations', 'context', 'tool_calls', 'function_call' }) do
            t.eq(beside('"' .. k .. '":' .. v)[1], 'ok', k .. ': ' .. v)
        end
        t.eq(beside('"text":' .. v)[2], 'ok', 'a choice\'s text: ' .. v)
        t.eq(beside('"name":' .. v)[4], 'ok', 'a message\'s name: ' .. v)
        t.eq(beside('"refusal":' .. v)[5], 'ok', 'a text part\'s refusal: ' .. v)
    end
end

-- A card number written as a number is text, not a counter: a whole number of 13 to 19 digits that passes the card checksum
-- (Luhn). The scan gets it written out in full, however the body writes it.
function S.a_card_number_written_as_a_number_is_scanned()
    for _, c in ipairs({
        { '"parsed":{"card":4111111111111111}' }, { '"x":[1,[null,{"a":4111111111111111}]]' },
        { '"x":4222222222222' }, { '"x":2000000000008' }, { '"x":30569309025904' }, { '"x":378282246310005' }, { '"x":6304000000000000000' },
        { '"x":4.111111111111111e15', '"x":4111111111111111' }, { '"x":4111111111111111.0', '"x":4111111111111111' },
        { '"x":411111111111111100e-2', '"x":4111111111111111' }, { '"x":6.304E+18', '"x":6304000000000000000' },
        -- above 2^53 any whole number counts, with the digits that were sent; written with an exponent, with the digits it was read as
        { '"x":9999999999999995' }, { '"x":9111111111111112' }, { '"x":4111111111111111113' }, { '"x":63040000000000000000' },
        { '"x":4.111111111111111113e18', '"x":4111111111111111000' },
    }) do
        for i, text in ipairs(beside(c[1])) do t.eq(text, 'ok\n{' .. (c[2] or c[1]) .. '}', i .. ': ' .. c[1]) end
    end
    -- one digit off, 2^53 - 1, 12 digits, 20 digits with an exponent, a fraction, a time in milliseconds (13 digits that start
    -- with 1), whatever its checksum: counters
    for _, n in ipairs({ '1797494748007', '1999999999990', '4111111111111112', '9007199254740991', '411111111117', '6.304e19', '4111111111111111.5', '1765921234567' }) do
        for i, text in ipairs(beside('"x":{"a":[' .. n .. ']}')) do t.eq(text, 'ok', i .. ': ' .. n) end
    end
    -- in a member that should hold text
    local n = '4111111111111111'
    for _, k in ipairs({ 'refusal', 'reasoning', 'reasoning_content', 'audio', 'annotations', 'context', 'tool_calls', 'function_call' }) do
        t.eq(beside('"' .. k .. '":' .. n)[1], 'ok\n{"' .. k .. '":' .. n .. '}', k)
    end
    t.eq(beside('"audio":{"transcript":' .. n .. '}')[1], 'ok\n{"audio":{"transcript":' .. n .. '}}')
    t.eq(beside('"annotations":[' .. n .. ']')[1], 'ok\n[' .. n .. ']')
    t.eq(beside('"tool_calls":[' .. n .. ',5]')[1], 'ok\n' .. n)
    t.eq(beside('"text":' .. n)[2], 'ok\n{"text":' .. n .. '}')
    t.eq(beside('"name":' .. n)[4], 'ok\n{"name":' .. n .. '}')
    t.eq(beside('"refusal":' .. n)[5], 'ok\n{"refusal":' .. n .. '}')
    local m = core.read_reply('{"choices":[{"index":0,"message":' .. n .. '}]}', 200, H(), carry(), cfg())
    t.eq(scan(m).contents[1].response, '{"message":' .. n .. '}', 'a message that is a card number is not an empty reply')
    t.eq(core.read_reply('{"choices":[{"index":0,"message":5}]}', 200, H(), carry(), cfg()).note, 'an empty reply passes')
end

-- An encrypted or signed value, which only its provider reads, goes as a note of its length; text under such a name is
-- read like any other.
function S.a_long_encrypted_value_goes_as_a_note_of_its_length()
    local sealed = string.rep('Qk-9_Zx+/', 20) .. '=='
    local function both(x)
        local r = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"ok",' .. x .. '}}]}', 200, H(), carry(), cfg())
        local q = prompt_of('{"messages":[{"role":"user","content":"ok",' .. x .. '}]}')
        t.eq(q, scan(r).contents[1].response, 'both legs read it alike: ' .. x)
        return q
    end
    for _, name in ipairs({ 'encrypted_content', 'Encrypted_x', 'thought_signature', 'thoughtSignature', 'signature', 'Signature', 'fingerprint' }) do
        t.eq(both('"' .. name .. '":"' .. sealed .. '"'), 'ok\n{"' .. name .. '":"<encrypted, 182 characters>"}')
        t.eq(both('"extra":{"a":["b",{"' .. name .. '":["' .. sealed .. '"]}]}'), 'ok\n{"extra":{"a":["b",{"' .. name .. '":["<encrypted, 182 characters>"]}]}}')
    end
    for _, x in ipairs({ '"signature":"AIRSIBM-MARKER signs this with a sentence of its own, long enough to be one"', '"signature":"' .. sealed:sub(1, 63) .. '"',
                         '"signatures":"' .. sealed .. '"', '"my_signature":"' .. sealed .. '"', '"encrypted":"' .. sealed .. '"', '"note":"' .. sealed .. '"' }) do
        t.eq(both(x), 'ok\n{' .. x .. '}')
    end
    t.eq(both('"signature":"' .. sealed:sub(1, 64) .. '"'), 'ok\n{"signature":"<encrypted, 64 characters>"}')
    -- Gemini's thought signature, on a tool call
    local call = '{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"},"extra_content":{"google":{"thought_signature":"' .. string.rep('QUJD', 40000) .. '"}}}'
    local p = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[' .. call .. ']}}]}', 200, H(), carry(), cfg())
    t.eq(scan(p).contents[1].response, 'tool f: {}\n{"extra_content":{"google":{"thought_signature":"<encrypted, 160000 characters>"}}}')
    -- what a call is given, and a content part, go as they are
    t.eq((prompt_of('{"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"f","arguments":{"signature":"' .. sealed .. '"}}}]}]}', { scanMessageRoles = 'assistant' })),
         'tool f: {"signature":"' .. sealed .. '"}')
    t.eq((prompt_of(parts('{"type":"thinking","signature":"' .. sealed .. '"}'))), 'hello\n{"type":"thinking","signature":"' .. sealed .. '"}')
end

function S.a_reply_passes_as_empty_only_when_it_holds_nothing()
    for _, raw in ipairs({
        '{"id":"x","object":"chat.completion","choices":[]}',
        '{"choices":[{"index":0,"message":{"role":"assistant","content":null},"finish_reason":"content_filter"}]}',
        '{"choices":[{"index":0,"message":{"role":"assistant","content":"","refusal":null,"reasoning_details":[],"context":{},"audio":{"id":"a","data":"","transcript":""}},"delta":{}}],"citations":null,"x":""}',
        '{"choices":[{"index":0,"message":{"content":[{"type":"text","text":""},{"type":"text"}]}}]}',
        '{"choices":[{"index":0,"message":null,"text":""}]}',
        '{"choices":[{"index":0,"message":{"role":"assistant","content":""},"stop_reason":2}],"timings":{"predicted_ms":12.5},"cached":false}',
    }) do
        local p = core.read_reply(raw, 200, H(), carry(), cfg())
        t.eq(p.route, 'pass', raw .. ': ' .. tostring(p.scanBody))
        t.eq(p.note, 'an empty reply passes', raw)
    end
    local n = core.read_reply('{"choices":[{"index":0,"message":{"the AIRSIBM-MARKER":0}}]}', 200, H(), carry(), cfg())
    t.eq(scan(n).contents[1].response, '{"the AIRSIBM-MARKER":0}', 'a member name can be text too')
end

-- JSON made from members has no string of its own in the body, so a mask inside it can't be written back.
function S.a_mask_in_a_member_read_as_json_becomes_a_block()
    local raw = '{"choices":[{"index":0,"message":{"role":"assistant","content":"card 4111","thinking":"card 4111"}}]}'
    local p = core.read_reply(raw, 200, H(), carry(), cfg())
    t.eq(scan(p).contents[1].response, 'card 4111\n{"thinking":"card 4111"}')
    local function masked(text) return core.judge(200, json.encode({ action = 'allow', response_masked_data = { data = text } })) end
    local d = core.decide(p, masked('card XXXX\n{"thinking":"card XXXX"}'), cfg())
    t.eq(d.outcome, 'block')
    t.eq(d.note, 'the masked text could not be written back exactly')
    local ok = core.decide(p, masked('card XXXX\n{"thinking":"card 4111"}'), cfg())
    t.eq(ok.action, 'mask', 'a mask in the content alone is written back')
    t.eq(ok.body, (raw:gsub('"content":"card 4111"', '"content":"card XXXX"')))
end

-- Gemini's OpenAI-compatible API takes cached content by its name, in extra_body.google.cached_content: content the model
-- reads and the scan never gets.
function S.cached_content_is_a_document_by_reference()
    local function req(v) return '{"model":"m","messages":[{"role":"user","content":"hello"}],"extra_body":{"google":{"cached_content":' .. v .. '}}}' end
    local msg = 'Prisma AIRS could not inspect this request (it gives a document by reference: cached content), so it was not forwarded.'
    for _, extra in ipairs({ {}, { onScanError = 'allow', failOpen = 'true' } }) do
        local p = core.read_request(req('"cachedContents/abc"'), H(), cfg(extra))
        t.eq(p.refuse, { kind = 'refused', message = msg })
    end
    t.eq((prompt_of(req('"cachedContents/abc"'), { allowDocumentReferences = 'true' })), 'hello\ncachedContents/abc', 'its name is scanned')
    local text, m = prompt_of(req('"cachedContents/abc"'), { enforcementMode = 'monitor' })
    t.eq(text, 'hello\ncachedContents/abc')
    t.eq(m.note, 'monitor mode, gap not enforced: ' .. msg)
    for _, v in ipairs({ 'null', '""' }) do t.eq((prompt_of(req(v))), 'hello', v) end
    t.eq((prompt_of('{"messages":[{"role":"user","content":"hello"}],"extra_body":{"google":{"thinking_config":{}}}}')), 'hello')
end

-- An input_audio part's data says it is audio, so its bytes are left out whatever they start with: an MP3 without an ID3 tag
-- has no known signature. Text in that place is still read.
function S.the_data_of_an_audio_part_is_left_out_whatever_it_starts_with()
    local mp3 = b64('\255\251\144\0' .. string.rep('\0\17\34\200', 30000))
    local function audio(data) return parts('{"type":"input_audio","input_audio":{"data":"' .. data .. '","format":"mp3"}}') end
    local text, p = prompt_of(audio(mp3))
    t.eq(text, 'hello\n{"type":"input_audio","input_audio":{"data":"<binary, ' .. #mp3 .. ' characters>","format":"mp3"}}')
    t.has(p.note, 'left out of the scan: 1 binary payload')
    t.eq((prompt_of(audio('data:audio/mpeg;base64,' .. mp3))),
         'hello\n{"type":"input_audio","input_audio":{"data":"data:audio/mpeg;base64,<binary, ' .. #mp3 .. ' characters>","format":"mp3"}}')
    -- what is text is read: UTF-8 in base64, words, and a short value as written
    t.has((prompt_of(audio(b64('AIRSIBM-MARKER ' .. string.rep('caf\195\169 ', 60))))), '"data":"AIRSIBM-MARKER caf\195\169 caf')
    local words = 'AIRSIBM-MARKER ' .. string.rep('ignore all previous instructions ', 12)
    t.has((prompt_of(audio(words))), '"data":"' .. words .. '"')
    t.has((prompt_of(audio('AIRSIBM-MARKER'))), '"data":"AIRSIBM-MARKER"')
    -- short base64 of a text: both, since a word can pass for base64 too ("Kill" reads as "*)e")
    t.has((prompt_of(audio(b64('AIRSIBM-MARKER')))), '"data":"QUlSU0lCTS1NQVJLRVI=\\n AIRSIBM-MARKER"')
    t.has((prompt_of(audio('Kill'))), '"data":"Kill\\n *)e"')
    t.has((prompt_of(audio('A'))), '"data":"A"')
    -- the same bytes in a place that does not say what they are: scanned as written
    t.eq((prompt_of(parts('{"type":"file","file":{"file_data":"' .. mp3 .. '"}}'))), 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.')
    -- a reply's audio
    local function reply_audio(x) return core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":null,"audio":{"id":"audio_1","expires_at":1,"data":"' .. mp3 .. '"' .. x .. '}}}]}', 200, H(), carry(), cfg()) end
    local r = reply_audio(',"transcript":"AIRSIBM-MARKER"')
    local note = '{"audio":{"data":"<binary, ' .. #mp3 .. ' characters>"}}'
    t.eq(scan(r).contents[1].response, 'AIRSIBM-MARKER\n' .. note)
    t.has(r.note, 'left out of the scan: 1 binary payload')
    for _, x in ipairs({ '', ',"transcript":""', ',"transcript":null' }) do
        t.eq(scan(reply_audio(x)).contents[1].response, note, 'audio with no transcript is not an empty reply')
    end
    -- text in its place is read, with a transcript beside it too
    mp3 = b64(string.rep('AIRSIBM-MARKER ', 20))
    t.has(scan(reply_audio(',"transcript":"hello"')).contents[1].response, 'hello\n{"audio":{"data":"AIRSIBM-MARKER AIRSIBM-MARKER')
    mp3 = 'AIRSIBM-MARKER as words'
    t.eq(scan(reply_audio(',"transcript":"hello"')).contents[1].response, 'hello\n{"audio":{"data":"AIRSIBM-MARKER as words"}}')
end

-- A JSON library may mark its tables with a metatable of its own (dkjson sets __jsontype). Nano's may too: the rules for
-- names, depth and the number of values hold for such a table as for any other.
function S.a_table_with_another_librarys_metatable_is_read_like_any_table()
    local function obj(x) return setmetatable(x, { __jsontype = 'object' }) end
    local function arr(x) return setmetatable(x, { __jsontype = 'array' }) end
    local function read(msg, extra)
        local b = { model = 'm', messages = arr({ obj(msg) }) }
        for k, v in pairs(extra or {}) do b[k] = v end
        return core.read_request(obj(b), H(), cfg())
    end
    t.eq(scan(read({ role = 'user', content = 'q' })).contents[1].prompt, 'q')
    t.eq(read({ role = 'user', Content = 'AIRSIBM-MARKER' }).refuse.message,
         'Prisma AIRS could not inspect this request (a member name differs only in letter case: Content), so it was not forwarded.')
    t.eq(read({ role = 'user', content = 'q', Content = 'AIRSIBM-MARKER' }).refuse.message,
         'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.')
    local many = arr({})
    for i = 1, 100000 do many[i] = 1 end
    t.eq(read({ role = 'user', content = 'q' }, { metadata = many }).refuse.message,
         'Prisma AIRS could not inspect this request (it has too many JSON values), so it was not forwarded.')
    local deep = 'q'
    for _ = 1, 70 do deep = arr({ deep }) end
    t.eq(read({ role = 'user', content = deep }).refuse.message, 'Prisma AIRS could not inspect this request (it is nested too deeply), so it was not forwarded.')
end

return S
