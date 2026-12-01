-- Reading OpenAI-compatible chat completions, the one format the guard reads, and building the scan.
local t = require('t')
local core = t.sources()
local json = core.json

local S = {}
local function cfg(raw)
    local base = { currentProfile = 'lab-profile' }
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
    t.eq(b.ai_profile.profile_name, 'lab-profile')
    t.eq(b.metadata.app_name, 'KrakenD-Gateway')
    t.eq(b.metadata.app_user, 'krakend')
    t.eq(b.metadata.ai_model, 'gpt-test')
    t.eq(b.tr_id, nil)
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
    local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { file_data = 'data:text/plain;base64,S1JBS0VORC1NQVJLRVI=' } } }) } }), H(), cfg())
    t.has(scan(p).contents[1].prompt, 'data:text/plain;base64,KRAKEND-MARKER')
end

-- A URL parser reads ' data:...' as a data: URL (spaces and control characters before it skipped, tabs and newlines in
-- its scheme ignored), and so does the reference rule, so such a value is inline: its text is read decoded, as it is
-- without them, not as raw base64.
function S.text_in_a_data_uri_after_spaces_or_control_characters_is_read()
    local payload = 'text/plain;base64,S1JBS0VORC1NQVJLRVIgc2VjcmV0'
    for _, v in ipairs({ 'data:', ' data:', '\tdata:', '\ndata:', ' \r\n\tdata:', 'da\nta:', 'DA\tTA:' }) do
        local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { filename = 'a.txt', file_data = v .. payload } } }) } }), H(), cfg())
        t.eq(p.route, 'scan', v)
        local text = scan(p).contents[1].prompt
        t.has(text, 'KRAKEND-MARKER secret', v)
        t.hasnt(text, 'S1JBS0VO', v)
        t.eq({ core.bytes_rule(v .. payload) }, { 'text', v .. 'text/plain;base64,KRAKEND-MARKER secret' }, v)
    end
end

function S.stream_model_and_ids()
    local p = core.read_request(body({ { role = 'user', content = 'q' } }, { stream = true }),
        H({ ['x-user-id'] = 'ada@example.com', ['X-Request-Id'] = 'req-1', ['x-session-id'] = 'sess 1', ['X-Agent-ID'] = 'agent-7' }), cfg({ onScanError = 'allow' }))
    t.eq(p.stream, 'body')
    t.eq(p.txnId, 'req-1')
    t.eq(p.sessionId, '', 'an id with a space is skipped')
    local b = scan(p)
    t.eq(b.transaction_id, 'req-1')
    t.eq(b.metadata.app_user, 'ada@example.com')
    t.eq(b.metadata.agent_meta.agent_id, 'agent-7')
    local long = core.read_request(body({ { role = 'user', content = 'q' } }), H({ ['x-user-id'] = string.rep('u', 101) }), cfg())
    t.eq(scan(long).metadata.app_user, 'krakend')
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
        { '{"model":"m","messages":[{"role":"user","content":"hello"}],"Messages":[{"role":"user","content":"KRAKEND-MARKER"}]}', '(it has duplicate JSON keys)' },
        { '{"model":"m","messages":[{"role":"user","content":"hello","Content":"KRAKEND-MARKER"}]}', '(it has duplicate JSON keys)' },
        { '{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"system","Role":"user","content":"KRAKEND-MARKER"}]}', '(it has duplicate JSON keys)' },
        { '{"model":"m","messages":[{"role":"user","content":"hello"}],"me\197\191\197\191ages":[{"role":"user","content":"KRAKEND-MARKER"}]}', '(it has duplicate JSON keys)' },
        -- a number LuaJIT can't read must not hide what follows it from the scan
        { '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"what is the weather"},1e9999999,{"type":"text","text":"KRAKEND-MARKER card 4111 1111 1111 1111"}]}]}', '(its body is not JSON)' },
        { '{"model":"m","messages":[{"role":"user","content":"hi"},1e9999999,{"role":"user","content":"KRAKEND-MARKER"}]}', '(its body is not JSON)' },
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

-- trim() used gsub('%s+$'), which backtracks across a long run of inner whitespace: a header holding 'a', 32,768 spaces
-- and 'b' took 2.3 s of CPU, and the steps trim every header they read.
function S.a_long_inner_whitespace_run_in_a_header_is_trimmed_in_linear_time()
    local v = 'a' .. string.rep(' ', 32768) .. 'b'
    local t0 = os.clock()
    local p = core.read_request(body({ { role = 'user', content = 'q' } }), H({ ['x-user-id'] = v }), cfg())
    local dt = os.clock() - t0
    t.ok(dt < 0.25 * t.SLOW, string.format('reading the headers took %.2f s of CPU', dt))
    t.eq(p.route, 'scan')
    t.eq(scan(p).metadata.app_user, 'krakend', 'over 100 characters')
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

function S.empty_bodies()
    local p = core.read_request('', H(), cfg())
    t.eq(p.route, 'pass')
    t.eq(p.note, 'a request with no body passes')
    local d = core.read_request('', H({ ['Content-Length'] = '12' }), cfg())
    t.eq(d.refuse.message, 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.')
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
                promptVerdict = 'allow', txnId = 'req-1', sessionId = '', appUser = 'krakend', agentId = '' }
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
-- encoding/json and case-insensitive ASP.NET binding read it as content, so the model would get it unscanned. When the
-- name a reader looks for is absent and another member of the same object folds to it, the body can't be read; objects
-- whose member names are the client's own (tool schemas, response_format, metadata) are not read. The name is written
-- with printable ASCII as it is and any other character as a \u escape.
function S.a_member_only_in_another_letter_case_is_refused()
    local function reason(name) return 'Prisma AIRS could not inspect this request (a member name differs only in letter case: ' .. name .. '), so it was not forwarded.' end
    for _, c in ipairs({
        { '{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"user","Content":"KRAKEND-MARKER card 4111 1111 1111 1111"}]}', 'Content' },
        { '{"model":"m","Messages":[{"role":"user","content":"KRAKEND-MARKER"}]}', 'Messages' },
        { '{"model":"m","me\197\191\197\191ages":[{"role":"user","content":"KRAKEND-MARKER"}]}', 'me\\u017f\\u017fages' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"funct\196\177on":{"name":"f","arguments":"KRAKEND-MARKER"}}]}]}', 'funct\\u0131on' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"type":"custom","custom":{"name":"f","\196\176nput":"KRAKEND-MARKER"}}]}]}', '\\u0130nput' },
        { '{"model":"m","messages":[{"role":"user","content":[{"Type":"text","text":"KRAKEND-MARKER"}]}]}', 'Type' },
        { '{"model":"m","messages":[{"role":"user","content":[{"type":"text","TEXT":"KRAKEND-MARKER"}]}]}', 'TEXT' },
        { '{"model":"m","messages":[{"Role":"user","content":"KRAKEND-MARKER"}]}', 'Role' },
        { '{"model":"m","messages":[{"role":"user","Name":"KRAKEND-MARKER","content":"q"}]}', 'Name' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"type":"function","Function":{"name":"f","arguments":"KRAKEND-MARKER"}}]}]}', 'Function' },
        { '{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[{"function":{"name":"f","Arguments":"KRAKEND-MARKER"}}]}]}', 'Arguments' },
        { '{"model":"m","Stream":true,"messages":[{"role":"user","content":"q"}]}', 'Stream' },
        { '{"Model":"m","messages":[{"role":"user","content":"q"}]}', 'Model' },
    }) do
        local p = core.read_request(c[1], H(), cfg({ scanMessageRoles = 'assistant' }))
        t.eq(p.route, 'refuse', c[1])
        t.eq(p.refuse.kind, 'refused', c[1])
        t.eq(p.refuse.message, reason(c[2]), c[1])
    end
    -- the same body passed as a table
    local tp = core.read_request({ model = 'm', messages = { { role = 'user', content = 'hello' }, { role = 'user', Content = 'KRAKEND-MARKER' } } }, H(), cfg())
    t.eq(tp.refuse and tp.refuse.message, reason('Content'))
    local td = core.read_request({ model = 'm', messages = { { role = 'user', content = 'hello', Content = 'KRAKEND-MARKER' } } }, H(), cfg())
    t.eq(td.refuse and td.refuse.message, 'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.',
         'two names that fold the same in a table are duplicates too')
    -- a reply choice with "Message"
    local r = core.read_reply('{"choices":[{"index":0,"Message":{"role":"assistant","content":"KRAKEND-MARKER"}}]}', 200, H(), carry(), cfg())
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
-- Prisma AIRS never sees: refused unless allowDocumentReferences is true, whatever onScanError or failOpen say. With
-- it true, the part is scanned as its JSON and the call goes on. A URL is read as a URL parser reads it: spaces and
-- control characters before it are skipped, and tabs and newlines in it ignored. Inline file data is read as text, and
-- an image by URL is scanned as its JSON.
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
                            '{"type":"file","file":{"file_data":" data:text/plain;base64,S1JBS0VORC1NQVJLRVI="}}',
                            '{"type":"file","file":{"file_data":"da\\tta:text/plain,hello"}}',
                            '{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}',
                            '{"type":"document","source":{"type":"text","media_type":"text/plain","data":"KRAKEND-MARKER"}}' }) do
        local p = core.read_request(req(part), H(), cfg())
        t.eq(p.route, 'scan', part .. ': ' .. tostring(p.refuse and p.refuse.message))
    end
    local d = core.decide(core.read_request(req('{"type":"file","file":{"file_id":"file-abc"}}'), H(), cfg()), nil, cfg())
    t.eq(d.action, 'refuse')
    t.eq(d.refusal.status, 200, 'in the chat shape, as any refusal of a chat request')
    local mon = cfg({ enforcementMode = 'monitor' })
    t.eq(core.decide(core.read_request(req('{"type":"file","file":{"file_id":"file-abc"}}'), H(), mon), nil, mon).action, 'pass', 'monitor mode changes nothing')
    -- inline file data: its text is read
    local inline = core.read_request(req('{"type":"file","file":{"filename":"a.txt","file_data":"data:text/plain;base64,S1JBS0VORC1NQVJLRVI="}}'), H(), cfg())
    t.eq(inline.route, 'scan', inline.refuse and inline.refuse.message)
    t.has(scan(inline).contents[1].prompt, 'KRAKEND-MARKER')
    local b64 = core.read_request(req('{"type":"file","file":{"filename":"a.txt","file_data":"S1JBS0VORC1NQVJLRVI="}}'), H(), cfg())
    t.eq(b64.route, 'scan', 'base64 file data is inline')
    -- an image by URL is out of scope: its JSON is scanned
    local img = core.read_request(req('{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}'), H(), cfg())
    t.eq(img.route, 'scan')
    t.has(scan(img).contents[1].prompt, 'https://example.com/a.png')
end

-- Mistral's file part names its file on the part itself ({"type":"file","file_id":...} or a file_url), with no nested
-- file object; both the nested object and the part are read. It is a document by
-- reference like the others: refused whatever onScanError and failOpen say, scanned as its JSON (the id or URL in it)
-- with allowDocumentReferences, and in monitor mode the rest is scanned and the refusal logged.
function S.a_file_part_that_names_its_file_on_the_part_is_a_reference()
    local function req(part)
        return '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"KRAKEND-MARKER summarise this"},' .. part .. ']}]}'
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
        t.eq(scan(a).contents[1].prompt, 'KRAKEND-MARKER summarise this\n' .. c[1], 'the id or URL is scanned')
        local m = core.read_request(req(c[1]), H(), mon)
        t.eq(m.route, 'scan', c[1])
        t.eq(scan(m).contents[1].prompt, 'KRAKEND-MARKER summarise this\n' .. c[1], c[1])
        t.eq(m.note, 'monitor mode, gap not enforced: ' .. msg(c[2]), c[1])
        local d = core.decide(m, core.judge(200, '{"action":"allow"}'), mon)
        t.eq(d.action, 'pass', c[1])
        t.eq(d.outcome, 'gap_unenforced', c[1])
        t.eq(json.decode(core.log_line(m, d, nil)).outcome, 'gap_unenforced', c[1])
    end
end

-- OpenAI requires a content part's type. A part without one is a shape this reader does not know, such as a Bedrock
-- Converse document block sent to a chat API, which a backend may read as a document by reference: it is refused
-- whatever onScanError, failOpen or allowDocumentReferences say. An empty part holds nothing and is scanned as {},
-- and the reply leg reads a part with no type by its text.
function S.a_content_part_with_no_type_is_refused()
    local function req(part) return '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"summarise this"},' .. part .. ']}]}' end
    local msg = 'Prisma AIRS could not inspect this request (a content part has no type), so it was not forwarded.'
    for _, part in ipairs({
        '{"document":{"format":"pdf","name":"report","source":{"s3Location":{"uri":"s3://bucket/report.pdf"}}}}',
        '{"text":"KRAKEND-MARKER"}',
        '{"type":null,"file":{"file_id":"file-abc"}}',
        '{"type":5,"text":"KRAKEND-MARKER"}',
    }) do
        for _, extra in ipairs({ {}, { onScanError = 'allow', failOpen = 'true' }, { allowDocumentReferences = 'true' } }) do
            local p = core.read_request(req(part), H(), cfg(extra))
            t.eq(p.route, 'refuse', part)
            t.eq(p.refuse.kind, 'refused', part)
            t.eq(p.refuse.message, msg, part)
        end
    end
    local tp = core.read_request({ model = 'm', messages = { { role = 'user', content = { { document = { source = { s3Location = { uri = 's3://b/r.pdf' } } } } } } } }, H(), cfg())
    t.eq(tp.refuse and tp.refuse.message, msg, 'a body passed as a table')
    local e = core.read_request(req('{}'), H(), cfg())
    t.eq(e.route, 'scan', e.refuse and e.refuse.message)
    t.eq(scan(e).contents[1].prompt, 'summarise this\n{}')
    local r = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":[{"text":"the answer"}]}}]}', 200, H(), carry(), cfg())
    t.eq(r.route, 'scan', r.refuse and r.refuse.message)
    t.eq(scan(r).contents[1].response, 'the answer')
end

-- Monitor mode never blocks, and it logs what enforce mode would have done. With a document by reference (or a part
-- with no type) in a request, the rest is read and scanned, the part as its JSON, and the part is logged as the
-- refusal it would have been.
function S.monitor_mode_scans_a_request_with_a_reference_and_logs_the_refusal()
    local mon = cfg({ enforcementMode = 'monitor' })
    local raw = '{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"KRAKEND-MARKER summarise this"},{"type":"file","file":{"file_id":"file-abc"}}]}]}'
    local why = 'Prisma AIRS could not inspect this request (it gives a document by reference: a file id), so it was not forwarded.'
    local p = core.read_request(raw, H(), mon)
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(scan(p).contents[1].prompt, 'KRAKEND-MARKER summarise this\n{"type":"file","file":{"file_id":"file-abc"}}')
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

-- The scan body goes to Prisma AIRS as UTF-8 (\u escapes would make text past ASCII two to three times the bytes).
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

-- The 10,485,760 body cap counts bytes, as what a body costs in memory and time on gopher-lua grows with its bytes; the
-- 262-character data URI head counts characters. The cap is lowered here so the bodies stay small.
function S.the_size_cap_counts_bytes_and_the_data_uri_head_characters()
    local saved = core.MAX_BODY
    local ok, err = pcall(function()
        core.MAX_BODY = 100
        local raw = '{"model":"m","messages":[{"role":"user","content":"' .. string.rep('\228\184\173', 15) .. '"}]}'
        t.ok(#raw <= 100, 'at most the cap in bytes')
        local p = core.read_request(raw, H(), cfg())
        t.eq(p.route, 'scan', p.refuse and p.refuse.message)
        local big = '{"model":"m","messages":[{"role":"user","content":"' .. string.rep('\228\184\173', 40) .. '"}]}'
        t.ok(#big > 100 and core.chars(big) <= 100, 'more bytes than the cap, fewer characters')
        t.eq(core.read_request(big, H(), cfg()).refuse.message, 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.')
        local rr = '{"choices":[{"index":0,"message":{"content":"' .. string.rep('\228\184\173', 15) .. '"}}]}'
        t.ok(#rr <= 100)
        t.eq(core.read_reply(rr, 200, H(), carry(), cfg()).route, 'scan')
        local rbig = '{"choices":[{"index":0,"message":{"content":"' .. string.rep('\228\184\173', 40) .. '"}}]}'
        t.ok(#rbig > 100 and core.chars(rbig) <= 100)
        t.eq(core.read_reply(rbig, 200, H(), carry(), cfg()).refuse.message, 'This response is too large for Prisma AIRS to inspect, so it was withheld.')
    end)
    core.MAX_BODY = saved
    if not ok then error(err, 0) end
    -- A data URI head of 219 characters (419 bytes) is a head: its text is decoded.
    local head = 'data:text/plain;x=' .. string.rep('\195\169', 200) .. ','
    local p = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { file_data = head .. 'card%204111' } } }) } }), H(), cfg())
    t.has(scan(p).contents[1].prompt, ',card 4111"')
    local long = 'data:text/plain;x=' .. string.rep('\195\169', 250) .. ','
    local q = core.read_request(body({ { role = 'user', content = json.array({ { type = 'file', file = { file_data = long .. 'card%204111' } } }) } }), H(), cfg())
    t.has(scan(q).contents[1].prompt, ',card%204111"', 'a head over 262 characters is not one')
end

-- A body that is not UTF-8 is refused as it is, never decoded a second time with each bad byte replaced (two table
-- entries per bad byte, a string three times the size). The cap counts bytes, so such a body over it is refused before
-- it is decoded.
function S.a_body_that_is_not_utf8_is_capped_and_cheap()
    local function req(content) return '{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"' .. content .. '"}]}' end
    local too_large = 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.'
    local saved = core.MAX_BODY
    local ok, err = pcall(function()
        core.MAX_BODY = 2097152
        local p = core.read_request(req(string.rep('\128', 6000000)), H(), cfg())
        t.eq(p.refuse and p.refuse.message, too_large, 'over the cap in bytes: refused before it is read')
        local r = core.read_reply('{"choices":[{"index":0,"message":{"content":"' .. string.rep('a\191', 1500000) .. '"}}]}', 200, H(), carry(), cfg())
        t.eq(r.refuse and r.refuse.message, 'This response is too large for Prisma AIRS to inspect, so it was withheld.')
        -- The cap counts bytes: well-formed text past it is refused too, before it is read.
        local over = core.read_request(req(string.rep('\228\184\173', 800000)), H(), cfg({ truncationFailClosed = 'false' }))
        t.eq(over.refuse and over.refuse.message, too_large, 'well-formed text past the cap in bytes')
    end)
    core.MAX_BODY = saved
    if not ok then error(err, 0) end
    collectgarbage('collect')
    local t0 = os.clock()
    local p = core.read_request(req(string.rep('\128', 31457280)), H(), cfg())
    local dt = os.clock() - t0
    t.eq(p.refuse and p.refuse.message, too_large)
    t.ok(dt < 1 * t.SLOW, string.format('a 30 MB body of continuation bytes took %.2f s of CPU', dt))
    collectgarbage('collect')
    t0 = os.clock()
    local q = core.read_request(req(string.rep('ab\128', 1747627)), H(), cfg())
    dt = os.clock() - t0
    t.eq(q.refuse and q.refuse.message, 'Prisma AIRS could not inspect this request (its body is not UTF-8), so it was not forwarded.')
    t.ok(dt < 0.25 * t.SLOW, string.format('a 5 MB body with bad bytes took %.2f s of CPU', dt))
end

-- Tool names and text part values that are not strings, and numbers and index names in JSON renderings, are written as
-- JavaScript writes them: a value with String() and a rendering with JSON.stringify.
function S.values_that_are_not_strings_read_as_javascript_writes_them()
    local raw = '{"model":"m","messages":[' ..
        '{"role":"assistant","tool_calls":[{"function":{"name":["KRAKEND-MARKER",["a",null,1.5]],"arguments":{}}},' ..
        '{"function":{"name":{"x":1},"arguments":"{}"}},{"function":{"name":0,"arguments":""}},{"function":{"name":1e21}}]},' ..
        '{"role":"user","content":[{"type":"refusal","refusal":4111111111111111},{"type":"text","refusal":true},{"type":"text","text":5}]},' ..
        '{"role":"user","content":[{"type":"image_url","z":1e20,"y":0.3333333333333333,"x":1e-7,"2":2,"1":3,"10":4,"01":5,"-1":6,"w":-0.0}]}' ..
        ']}'
    local p = core.read_request(raw, H(), cfg({ scanMessageRoles = 'assistant' }))
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(scan(p).contents[1].prompt, table.concat({
        'tool KRAKEND-MARKER,a,,1.5: {}',
        'tool [object Object]: {}',
        'tool unknown: ',
        'tool 1e+21: ',
        '4111111111111111',
        'true',
        '{"1":3,"2":2,"10":4,"type":"image_url","z":100000000000000000000,"y":0.3333333333333333,"x":1e-7,"01":5,"-1":6,"w":0}',
    }, '\n'))
    local only = core.read_request('{"model":"m","messages":[{"role":"user","content":[{"type":"refusal","refusal":4111111111111111}]}]}', H(), cfg())
    t.eq(only.route, 'scan', 'a numeric refusal part is text to scan, not nothing to inspect')
end

-- A request full of 17-digit subnormals in an image part: every number is written into the part's JSON for the scan, and
-- the shortest-digits search made a 96 KB request with 4,000 of them cost 6.5 s of CPU. A body may hold 1,000 numbers
-- past 1e+-30, so 1,000 are read and written, and one more is refused.
function S.a_request_full_of_subnormals_reads_in_well_under_a_second()
    local function req(n)
        local nums = {}
        for i = 1, n do nums[i] = '2.2250738585072009e-308' end
        return '{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"image_url",' ..
               '"image_url":{"url":"https://example.com/a.png"},"x":[' .. t.join(nums, ',') .. ']}]}]}'
    end
    local raw = req(1000)
    local t0 = os.clock()
    local p = core.read_request(raw, H(), cfg())
    local dt = os.clock() - t0
    t.ok(dt < 0.5 * t.SLOW, string.format('reading %d bytes took %.2f s of CPU', #raw, dt))
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.has(scan(p).contents[1].prompt, '"x":[2.225073858507201e-308,2.225073858507201e-308,')
    t.eq(core.read_request(req(1001), H(), cfg()).refuse.message,
         'Prisma AIRS could not inspect this request (it has too many very large or very small numbers), so it was not forwarded.')
end

-- More than 1,000 numbers past 1e+-30 make a body too costly to read, on either leg, even in a member the reader never
-- reads (decoding 1 MB of 1e300 costs about 8 s of CPU). Log probabilities sit near 1 and are not counted.
function S.a_body_full_of_numbers_far_from_one_is_refused_quickly()
    local function many(tok, n) return '[' .. string.rep(tok .. ',', n - 1) .. tok .. ']' end
    local raw = '{"model":"gpt-test","messages":[{"role":"user","content":"hello"}],"metadata":{"x":' .. many('1e300', 174762) .. '}}'
    collectgarbage('collect')
    local t0 = os.clock()
    local p = core.read_request(raw, H(), cfg())
    local dt = os.clock() - t0
    t.eq(p.refuse and p.refuse.message, 'Prisma AIRS could not inspect this request (it has too many very large or very small numbers), so it was not forwarded.')
    t.ok(dt < 0.4 * t.SLOW, string.format('reading 1 MB of 1e300 took %.2f s of CPU', dt))
    t.eq(core.read_request(raw, H(), cfg({ onScanError = 'allow' })).route, 'pass', 'onScanError=allow lets it pass, as any body that can\'t be read')
    local r = core.read_reply('{"choices":[{"index":0,"message":{"content":"x"}}],"usage":{"x":' .. many('1e-300', 1001) .. '}}', 200, H(), carry(), cfg())
    t.eq(r.refuse and r.refuse.message, 'Prisma AIRS could not inspect this response (it has too many very large or very small numbers), so it was withheld.')
    local lp = {}
    for i = 1, 5000 do
        lp[i] = '{"token":"t","logprob":-1.9361264e-07,"bytes":[116],"top_logprobs":[{"token":"t","logprob":-15.250001,"bytes":[116]}]}'
    end
    local rr = core.read_reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"answer"},"logprobs":{"content":[' ..
                               t.join(lp, ',') .. ']}}]}', 200, H(), carry(), cfg())
    t.eq(rr.route, 'scan', rr.refuse and rr.refuse.message)
    t.eq(scan(rr).contents[1].response, 'answer')
end

-- Every number in a part's JSON was written for the scan before the size limit was checked, and one past 1e15 or under
-- 1e-4 takes about two microseconds to write: 10 MB of 3e-7 in an image part cost 5.5 s of CPU, only to be refused as
-- too large. The JSON is written from the end of the text the leg keeps (a prompt's newest part, a reply's first) and
-- stops once that text is past maxScanChars, so the outcome is the same: refused as too large, or, with
-- truncationFailClosed false, the same characters scanned. The parts of turns that are not scanned are not written.
function S.a_part_full_of_small_numbers_is_written_only_as_far_as_the_scan_reads()
    local function nums(tok, mb) local n = math.floor(mb * 1000000 / (#tok + 1)); return '[' .. string.rep(tok .. ',', n - 1) .. tok .. ']' end
    local function image(x) return '{"type":"image_url","image_url":{"url":"https://x.test/a.png"},"x":' .. x .. '}' end
    local function timed(raw, fn)
        collectgarbage('collect')
        local t0 = os.clock()
        local p = fn()
        local dt = os.clock() - t0
        t.ok(dt < 0.4 * #raw / 1000000 * t.SLOW, string.format('reading %.1f MB took %.2f s of CPU', #raw / 1000000, dt))
        return p
    end
    local too_large = 'This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.'
    -- Parts under the value budget (100,000), whose JSON is still far past maxScanChars.
    for _, tok in ipairs({ '3e-7', '7e-30' }) do
        for _, mb in ipairs({ 0.45 }) do
            local part = image(nums(tok, mb))
            local raw = '{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"KRAKEND-MARKER"},' .. part ..
                        ']},{"role":"user","content":"card 4111 1111 1111 1111"}]}'
            local p = timed(raw, function() return core.read_request(raw, H(), cfg()) end)
            t.eq(p.refuse and p.refuse.message, too_large, tok)
            local c = timed(raw, function() return core.read_request(raw, H(), cfg({ truncationFailClosed = 'false' })) end)
            t.eq(c.route, 'scan', c.refuse and c.refuse.message)
            t.eq(c.note, 'scanned the newest 100000 characters')
            t.ok(scan(c).contents[1].prompt == string.sub('KRAKEND-MARKER\n' .. part .. '\ncard 4111 1111 1111 1111', -100000),
                 'the newest 100,000 characters: ' .. tok)
        end
    end
    -- a reply keeps its first characters
    local part = image(nums('3e-7', 0.45))
    local rr = '{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"the answer"},' .. part .. ']}}]}'
    local r = timed(rr, function() return core.read_reply(rr, 200, H(), carry(), cfg()) end)
    t.eq(r.refuse and r.refuse.message, 'This response is larger than Prisma AIRS is set to inspect, so it was withheld.')
    local rc = timed(rr, function() return core.read_reply(rr, 200, H(), carry(), cfg({ truncationFailClosed = 'false' })) end)
    t.eq(rc.note, 'scanned the first 100000 characters')
    t.ok(scan(rc).contents[1].response == string.sub('the answer\n' .. part, 1, 100000), 'the first 100,000 characters')
    t.eq(scan(rc).contents[1].prompt, 'the question')
    -- a system turn's part and a tool call's arguments, read only when scanMessageRoles lists them
    local x = nums('3e-7', 0.2)
    local raw = '{"model":"gpt-test","messages":[{"role":"system","content":[' .. image(x) .. ']},' ..
                '{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":{"x":' .. x .. '}}}]},' ..
                '{"role":"user","content":"KRAKEND-MARKER"}]}'
    local q = timed(raw, function() return core.read_request(raw, H(), cfg()) end)
    t.eq(q.route, 'scan', q.refuse and q.refuse.message)
    t.eq(scan(q).contents[1].prompt, 'KRAKEND-MARKER')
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

-- A body passed as a Lua table has no [] or {} of its own. An empty table holds nothing either way, so it reads as
-- whichever the reader expects: "content": [] and "choices": [] are empty lists.
function S.an_empty_table_reads_as_an_empty_list_or_object()
    local tbl = { model = 'gpt-test', messages = {
        { role = 'user', content = 'hello KRAKEND-MARKER', metadata = {} },
        { role = 'assistant', content = {}, tool_calls = { { id = 'c1', type = 'function', ['function'] = { name = 'lookup', arguments = '{}' } } } },
        { role = 'tool', tool_call_id = 'c1', content = 'result' } } }
    local p = core.read_request(tbl, H(), cfg())
    t.eq(p.route, 'scan', p.refuse and p.refuse.message)
    t.eq(scan(p).contents[1].prompt, 'hello KRAKEND-MARKER\nresult')
    local r = core.read_reply({ id = 'r', object = 'chat.completion', model = 'gpt-test', choices = {} }, 200, H(), carry(), cfg())
    t.eq(r.route, 'pass', r.refuse and r.refuse.message)
    t.eq(r.note, 'an empty reply passes')
    local e = core.read_request({ model = 'gpt-test', messages = { {}, { role = 'user', content = { {}, { type = 'text', text = 'q' } } } } }, H(), cfg())
    t.eq(e.route, 'scan', e.refuse and e.refuse.message)
    t.eq(scan(e).contents[1].prompt, '{}\nq', 'an empty message reads as an empty object, an empty part as its JSON')
    t.eq(core.judge(200, { action = 'allow', prompt_detected = {}, tool_detected = {} }).outcome, 'allow')
end

-- A body that is not a chat completions request (no messages, as in embeddings, completions, Responses or Gemini, or a
-- top-level system or anthropic_version, as in Anthropic Messages) is another API's request: refused as an endpoint the
-- guard does not read, HTTP 403 with an OpenAI-style error, and its reply the same way.
function S.another_apis_request_is_an_endpoint_it_does_not_read()
    local msg = 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.'
    for _, b in ipairs({
        '{"model":"text-embedding-3-small","input":"KRAKEND-MARKER"}',
        '{"model":"m","prompt":"KRAKEND-MARKER"}',
        '{"model":"msg-model","max_tokens":64,"system":"SYSTEM KRAKEND-MARKER","messages":[{"role":"user","content":"hi"}]}',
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

-- A chat body with a top-level system (or anthropic_version) member is another API's request. A body this reader does
-- not read is refused whatever onScanError or failOpen say, so no member a client adds can turn the scans off.
function S.another_apis_request_is_refused_whatever_onScanError_and_failOpen_say()
    local open = cfg({ onScanError = 'allow', failOpen = 'true' })
    local msg = 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.'
    for _, b in ipairs({
        '{"model":"m","max_tokens":64,"system":"","messages":[{"role":"user","content":"KRAKEND-MARKER card 4111 1111 1111 1111"}]}',
        '{"model":"m","anthropic_version":"x","messages":[{"role":"user","content":"KRAKEND-MARKER"}]}',
        '{"model":"text-embedding-3-small","input":"KRAKEND-MARKER"}',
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

-- A "stream": true request whose body can't be decoded: a body with duplicate keys is parsed all the same (the later of
-- two members wins, as JSON.parse keeps it), so it is refused as the client's stream naming its model, which an SDK in
-- stream mode shows. Any other body that can't be decoded (not JSON, not UTF-8, nested too deeply) is refused as plain
-- JSON: reading it a second time only for the refusal's shape would cost a pass over the whole body, and "stream": true
-- found in a deep body's text could be a nested member's rather than the top level's.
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

-- A streamed reply reaches Lua's answer step in one piece, after the model has sent all of it, and can't be
-- inspected there, so a request that asks for one is refused before the scan and the model. The refusal comes as the
-- client's own stream. onScanError=allow scans the prompt as usual; the stream then passes unscanned (the reply leg's
-- gap).
local STREAM_MSG = "Prisma AIRS can't inspect a streamed response on this gateway, so this request (it asks for one) was not forwarded."
function S.a_stream_request_is_refused_before_the_scan()
    local p = core.read_request(body({ { role = 'user', content = 'hello' } }, { stream = true }), H(), cfg())
    t.eq(p.route, 'refuse')
    t.eq(p.refuse.message, STREAM_MSG)
    t.eq(p.scanBody, nil, 'nothing to scan')
    local d = core.decide(p, nil, cfg())
    t.eq(d.action, 'refuse')
    t.eq(d.refusal.status, 200)
    t.eq(d.refusal.headers['Content-Type'], 'text/event-stream')
    t.has(d.refusal.body, STREAM_MSG)
    t.has(d.refusal.body, 'data: [DONE]')
end

function S.a_stream_request_is_scanned_when_on_scan_error_allows()
    local p = core.read_request(body({ { role = 'user', content = 'hello' } }, { stream = true }), H(), cfg({ onScanError = 'allow' }))
    t.eq(p.route, 'scan')
    t.eq(scan(p).contents[1].prompt, 'hello')
end

function S.monitor_mode_lets_a_stream_request_through()
    local p = core.read_request(body({ { role = 'user', content = 'hello' } }, { stream = true }), H(), cfg({ enforcementMode = 'monitor' }))
    local d = core.decide(p, nil, cfg({ enforcementMode = 'monitor' }))
    t.eq(d.action, 'pass')
end

return S
