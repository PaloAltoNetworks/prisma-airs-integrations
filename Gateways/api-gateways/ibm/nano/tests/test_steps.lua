-- The two Nano steps through the stand-in: what each writes into Nano's messages for every outcome, and what the
-- Prisma AIRS call carries.
local t = require('t')
local core = require('core')
local steps = require('steps')
local stub = require('nano_stub')
local fake = require('fake_airs')
local json = core.json

local S = {}
local CARD, KEY = '4111 1111 1111 1111', 'k3y-for-tests-only'
local SETTINGS = { currentProfile = 'test-profile' }
local function settings(extra)
    local s = {}
    for k, v in pairs(SETTINGS) do s[k] = v end
    for k, v in pairs(extra or {}) do s[k] = v end
    return s
end
local function chat(text, extra)
    local b = { model = 'gpt-test', messages = json.array({ { role = 'user', content = text } }) }
    for k, v in pairs(extra or {}) do b[k] = v end
    return json.encode(b)
end
-- A request step run: opts.answer is the Prisma AIRS answer; opts.read_as, opts.vars, opts.table as the stand-in takes them;
-- opts.headers adds request headers.
local function run_request(text, answer, opts)
    opts = opts or {}
    local body = text and chat(text) or nil
    local headers = { ['Content-Type'] = 'application/json', ['Content-Length'] = body and tostring(#body) or nil }
    for k, v in pairs(opts.headers or {}) do headers[k] = v end
    local ctx, world = stub.new({ read_as = opts.read_as, vars = opts.vars or { prismaAirsApiKey = KEY },
        request = { headers = headers, body = body, table = opts.table } })
    world.actions['prisma-airs-scan'] = fake.action(world, answer)
    steps.request(ctx, settings(opts.settings), core)
    return ctx, world
end
local function lines(world)
    local out = {}
    for _, l in ipairs(world.console) do out[#out + 1] = l[2] end
    return out
end
local function refusal_text(world)
    local r = world.messages.response
    return (json.decode(r.body:read())).choices[1].message.content
end

function S.allow_leaves_the_request_and_writes_no_response()
    local ctx, world = run_request('hello', fake.allow())
    t.eq(world.messages.response, nil)
    t.eq(world.vars.prismaAirsStop, nil)
    t.eq(world.messages.request.body.writes, nil, 'the request body is not rewritten')
    local carry = json.decode(world.messages.prismaAirsCarry.body:read())
    t.eq(carry.promptVerdict, 'allow')
    t.eq(carry.answered, false)
    t.eq(#lines(world), 1)
    t.eq(json.decode(lines(world)[1]).outcome, 'allow')
end

function S.the_scan_carries_the_key_only_in_its_header()
    local _, world = run_request('card ' .. CARD, fake.block())
    t.eq(#world.scans, 1)
    local scan = world.scans[1]
    t.eq(scan.headers['x-pan-token'], KEY)
    t.eq(scan.headers['content-type'], 'application/json')
    local body = json.decode(scan.body)
    t.eq(body.contents[1].prompt, 'card ' .. CARD)
    t.hasnt(scan.body, KEY)
    for _, l in ipairs(lines(world)) do t.hasnt(l, KEY); t.hasnt(l, CARD) end
    t.hasnt(world.messages.response.body:read(), KEY)
end

function S.block_writes_the_refusal_and_marks_it()
    local _, world = run_request('card ' .. CARD, fake.block())
    local r = world.messages.response
    t.eq(r.status, 200)
    t.eq(r.headers:get('x-airs-blocked'), 'true')
    t.eq(r.headers:get('x-airs-kind'), 'block')
    t.eq(r.headers:get('content-type'), 'application/json')
    t.has(refusal_text(world), 'Request blocked by Prisma AIRS security policy.')
    t.eq(json.decode(world.messages.prismaAirsCarry.body:read()).answered, true)
    t.eq(world.vars.prismaAirsStop, 'true', 'the stop step may test the variable instead of the header')
end

function S.mask_rewrites_the_request()
    local _, world = run_request('my card ' .. CARD, fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}'))
    t.eq(world.messages.response, nil)
    local b = json.decode(world.messages.request.body:read())
    t.eq(b.messages[1].content, 'my card XXXXXXXXXXXXXXXXXXX')
end

function S.a_scan_action_that_fails_is_a_failure()
    local _, world = run_request('hello', { raise = 'TimeoutError: no answer' })
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'failure')
    t.eq(refusal_text(world), 'Prisma AIRS could not scan this request, so it was not forwarded.')
    local _, w2 = run_request('hello', { raise = 'TimeoutError' }, { settings = { failOpen = true } })
    t.eq(w2.messages.response, nil, 'failOpen lets it through')
    local _, w3 = run_request('hello', { none = true })
    t.eq(w3.messages.response.headers:get('x-airs-kind'), 'failure', 'no answer written')
    local _, w4 = run_request('hello', { status = 200, body = '<html>' })
    t.eq(w4.messages.response.headers:get('x-airs-kind'), 'failure')
end

function S.a_missing_key_is_configuration_whatever_failOpen_says()
    for _, vars in ipairs({ {}, { prismaAirsApiKey = '  ' }, { prismaAirsApiKey = 5 } }) do
        local _, world = run_request('hello', fake.allow(), { vars = vars, settings = { failOpen = true } })
        t.eq(#world.scans, 0, 'no scan without a key')
        t.eq(world.messages.response.headers:get('x-airs-kind'), 'config')
        t.eq(refusal_text(world), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: prismaAirsApiKey.')
    end
    local _, ws = run_request('hello', fake.allow(), { vars = { prismaAirsApiKey = '  ' .. KEY .. '\n' } })
    t.eq(ws.scans[1].headers['x-pan-token'], KEY, 'the key is trimmed')
end

function S.the_key_is_trimmed_in_linear_time()
    local t0 = os.clock()
    local _, world = run_request('hello', fake.allow(), { vars = { prismaAirsApiKey = ' k' .. string.rep(' ', 32768) .. 'k ' } })
    local dt = os.clock() - t0
    t.ok(dt < 0.25, string.format('the request step took %.2f s of CPU', dt))
    t.eq(world.scans[1].headers['x-pan-token'], 'k' .. string.rep(' ', 32768) .. 'k')
end

function S.bad_settings_refuse_naming_the_setting()
    local _, world = run_request('hello', fake.allow(), { settings = { failOpen = 'maybe' } })
    t.eq(#world.scans, 0)
    t.eq(refusal_text(world), core.config_message('failOpen'))
end

function S.a_body_nano_parsed_itself()
    local tbl = { model = 'gpt-test', messages = { { role = 'user', content = 'my card ' .. CARD } } }
    local _, world = run_request('my card ' .. CARD, fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}'), { read_as = 'table', table = tbl })
    t.eq(world.scans[1] ~= nil, true)
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'block', 'no raw text to write a mask back into')
    local _, w2 = run_request('hello', fake.allow(), { read_as = 'buffer' })
    t.eq(json.decode(w2.scans[1].body).contents[1].prompt, 'hello', 'a Buffer is read as text')
end

function S.a_body_that_cannot_be_read_is_refused()
    local _, world = run_request('hello', fake.allow(), { read_as = 'throw' })
    t.eq(refusal_text(world), 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.')
    local _, w2 = run_request('hello', fake.allow(), { read_as = 'nil' })
    t.eq(refusal_text(w2), 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.',
         'nil while the headers say a body was sent')
end

-- Accept-Encoding is never forwarded, so the model's reply comes back uncompressed and can be read. Left on, a compressed
-- reply would be refused by default, and pass unscanned with onScanError=allow.
function S.accept_encoding_is_never_forwarded()
    for i, c in ipairs({
        { 'hello', fake.allow(), {} },
        { 'my card ' .. CARD, fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}'), {} },
        { 'card ' .. CARD, fake.block(), { settings = { enforcementMode = 'monitor' } } },
        { 'hello', fake.allow(), { read_as = 'throw', settings = { onScanError = 'allow' } } },
        { 'hello', { raise = 'TimeoutError' }, { settings = { failOpen = true } } },
    }) do
        local opts = c[3]
        opts.headers = { ['Accept-Encoding'] = 'gzip, deflate, br' }
        local _, world = run_request(c[1], c[2], opts)
        t.eq(world.messages.response, nil, 'case ' .. i .. ': the call goes on')
        t.eq(world.messages.request.headers:get('accept-encoding'), nil, 'case ' .. i .. ': Accept-Encoding is removed')
        t.eq(world.messages.request.headers:get('content-type'), 'application/json', 'case ' .. i .. ': other headers stay')
    end
end

-- An offer of HTTP/2 over plain HTTP, which Java's own HTTP client adds to a first request, is taken off, so the backend can't
-- take it up and carry the rest of the connection unseen. Any other upgrade is refused.
function S.an_offer_of_http2_is_taken_off_the_request()
    local offer = { Upgrade = 'h2c', ['HTTP2-Settings'] = 'AAMAAABk', Connection = 'Upgrade, HTTP2-Settings' }
    for i, c in ipairs({
        { 'hello', fake.allow(), {} },
        { 'my card ' .. CARD, fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}'), {} },
        { 'card ' .. CARD, fake.block(), { settings = { enforcementMode = 'monitor' } } },
        { 'hello', fake.allow(), { settings = { enforcementMode = 'monitor', failOpen = 'maybe' } } },
        { 'hello', fake.allow(), { read_as = 'throw', settings = { onScanError = 'allow' } } },
    }) do
        local opts = c[3]
        opts.headers = offer
        local _, world = run_request(c[1], c[2], opts)
        t.eq(world.messages.response, nil, 'case ' .. i .. ': the call goes on')
        for _, name in ipairs({ 'upgrade', 'http2-settings' }) do t.eq(world.messages.request.headers:get(name), nil, 'case ' .. i .. ': ' .. name .. ' is removed') end
        t.eq(world.messages.request.headers:get('content-type'), 'application/json', 'case ' .. i .. ': other headers stay')
    end
    local _, ws = run_request('hello', fake.allow(), { headers = { Upgrade = 'websocket' } })
    t.eq(refusal_text(ws), 'Prisma AIRS does not inspect upgraded connections (a WebSocket), so this one was not opened.')
    t.eq(#ws.scans, 0)
end

function S.monitor_mode_changes_nothing()
    local _, world = run_request('card ' .. CARD, fake.block(), { settings = { enforcementMode = 'monitor' } })
    t.eq(world.messages.response, nil)
    t.eq(world.messages.request.body.writes, nil)
    t.eq(json.decode(lines(world)[1]).outcome, 'monitored_block')
end

-- A request with a document by reference, in monitor mode: the rest is scanned, the call goes on, and the log names the
-- refusal enforce mode gives it.
function S.monitor_mode_scans_a_request_with_a_document_by_reference()
    local parts = json.array({ { type = 'text', text = 'summarise this' }, json.ordered({ 'type', 'file' }, { type = 'file', file = { file_id = 'file-abc' } }) })
    local why = 'Prisma AIRS could not inspect this request (it gives a document by reference: a file id), so it was not forwarded.'
    local _, world = run_request(parts, fake.allow(), { settings = { enforcementMode = 'monitor' } })
    t.eq(#world.scans, 1, 'the rest of the request is scanned')
    t.eq(json.decode(world.scans[1].body).contents[1].prompt, 'summarise this\n{"type":"file","file":{"file_id":"file-abc"}}')
    t.eq(world.messages.response, nil, 'the call goes on')
    t.eq(world.vars.prismaAirsStop, nil)
    local line = json.decode(lines(world)[1])
    t.eq(line.outcome, 'gap_unenforced')
    t.has(line.note, why)
    local _, w2 = run_request(parts, fake.allow(), { settings = { onScanError = 'allow', failOpen = true } })
    t.eq(#w2.scans, 0, 'enforce mode: refused unscanned, whatever onScanError and failOpen say')
    t.eq(refusal_text(w2), why)
    t.eq(w2.vars.prismaAirsStop, 'true')
end

-- The reply step, after a request step in the same stand-in.
local function run_both(text, reply_body, answers, opts)
    opts = opts or {}
    local ctx, world = stub.new({ vars = { prismaAirsApiKey = KEY },
        request = { headers = opts.headers or { ['Content-Type'] = 'application/json' }, body = chat(text, opts.extra) } })
    local n = 0
    world.actions['prisma-airs-scan'] = function(c)
        n = n + 1
        return fake.action(world, answers[n])(c)
    end
    steps.request(ctx, settings(opts.settings), core)
    if opts.backend ~= false then
        local resp = ctx:create_message('response')
        resp.status = opts.status or 200
        resp.headers = opts.reply_headers or { ['Content-Type'] = opts.ctype or 'application/json' }
        resp.body:write(reply_body)
    end
    if opts.drop_carry then world.messages.prismaAirsCarry = nil end
    steps.reply(ctx, settings(opts.settings), core)
    return ctx, world
end
local function model_reply(text)
    return json.encode({ id = 'r', object = 'chat.completion', model = 'gpt-test',
                         choices = json.array({ { index = 0, message = { role = 'assistant', content = text }, finish_reason = 'stop' } }) })
end

function S.reply_allow_leaves_the_reply()
    local _, world = run_both('hi', model_reply('hello there'), { fake.allow(), fake.allow() })
    t.eq(json.decode(world.messages.response.body:read()).choices[1].message.content, 'hello there')
    t.eq(json.decode(world.scans[2].body).contents[1], { prompt = 'hi', response = 'hello there' })
    t.eq(#lines(world), 2)
end

function S.reply_block_replaces_the_reply()
    local _, world = run_both('hi', model_reply('the card is ' .. CARD), { fake.allow(), fake.block('response') })
    local r = world.messages.response
    t.eq(r.headers:get('x-airs-kind'), 'block')
    t.has(refusal_text(world), 'Response blocked by Prisma AIRS security policy.')
    t.hasnt(r.body:read(), CARD)
end

function S.reply_mask()
    local _, world = run_both('hi', model_reply('the card is ' .. CARD),
                              { fake.allow(), fake.allow(',"response_masked_data":{"data":"the card is XXXXXXXXXXXXXXXXXXX"}') })
    t.eq(json.decode(world.messages.response.body:read()).choices[1].message.content, 'the card is XXXXXXXXXXXXXXXXXXX')
end

function S.reply_without_the_request_record_is_refused()
    local _, world = run_both('hi', model_reply('x'), { fake.allow(), fake.allow() }, { drop_carry = true })
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'failure')
    t.eq(refusal_text(world), 'Prisma AIRS could not scan this response, so it was withheld.')
end

function S.the_reply_leg_never_reads_the_request_legs_answer()
    local _, world = run_both('hi', model_reply('x'), { fake.allow(), { none = true } })
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'failure', 'no answer to the reply scan, though the request scan was answered')
end

function S.a_refused_request_stays_refused_if_the_stop_step_did_not_stop()
    local _, world = run_both('card ' .. CARD, model_reply('model text'), { fake.block(), fake.allow() })
    t.eq(#world.scans, 1, 'the reply is not scanned')
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'block')
    t.has(refusal_text(world), 'Request blocked by Prisma AIRS security policy.')
    t.hasnt(world.messages.response.body:read(), 'model text')
end

function S.a_non_2xx_reply_passes_and_a_stream_is_refused()
    local _, world = run_both('hi', '{"error":{"message":"bad"}}', { fake.allow() }, { status = 400 })
    t.eq(world.messages.response.status, 400)
    t.eq(#world.scans, 1)
    -- one that carries text of the model's is scanned: on an allow it goes on as it came, with its own status
    local failed = '{"error":{"message":"Failed to call a function.","code":"tool_use_failed","failed_generation":"card ' .. CARD .. '"}}'
    local _, w1 = run_both('hi', failed, { fake.allow(), fake.allow() }, { status = 400 })
    t.eq(#w1.scans, 2)
    t.has(w1.scans[2].body, 'card ' .. CARD)
    t.eq({ w1.messages.response.status, w1.messages.response.body:read(), w1.messages.response.body.writes }, { 400, failed, 1 }, 'written once, by the backend')
    local _, wb = run_both('hi', failed, { fake.allow(), fake.block('response') }, { status = 400 })
    t.eq(wb.messages.response.status, 200)
    t.eq(wb.messages.response.headers:get('x-airs-kind'), 'block')
    t.hasnt(wb.messages.response.body:read(), CARD)
    local _, w2 = run_both('hi', 'data: {}\n\n', { fake.allow() }, { ctype = 'text/event-stream', extra = { stream = true } })
    t.eq(w2.messages.response.headers:get('content-type'), 'text/event-stream', 'the refusal goes back as a stream')
    t.has(w2.messages.response.body:read(), 'an event stream')
end

-- The log line is an argument of console.info, never its format: as the format, a '%' in an id header would make the step
-- raise after its decision, and the guard answer 503 on every call from that client.
function S.a_percent_in_an_id_header_never_breaks_the_log()
    local _, world = run_request('hello', fake.allow(), { headers = { ['X-Correlation-Id'] = 'abc%3D%3D', ['X-Session-Id'] = '50%done' } })
    t.eq(world.messages.response, nil)
    t.eq(#lines(world), 1)
    t.eq(json.decode(lines(world)[1]).outcome, 'allow')
    t.has(lines(world)[1], 'abc%3D%3D')
    local _, w2 = run_both('hi', model_reply('there'), { fake.allow(), fake.allow() },
                           { headers = { ['Content-Type'] = 'application/json', ['X-Correlation-Id'] = 'abc%3D%3D' } })
    t.eq(#lines(w2), 2, 'the reply step logs too')
    t.has(lines(w2)[2], 'abc%3D%3D')
end

-- Another API's request (an embeddings body) is answered as an endpoint these steps don't read.
function S.another_apis_request_is_refused_as_an_endpoint_it_does_not_read()
    local ctx, world = stub.new({ vars = { prismaAirsApiKey = KEY },
        request = { headers = { ['Content-Type'] = 'application/json' }, body = '{"model":"text-embedding-3-small","input":"AIRSIBM-MARKER"}' } })
    world.actions['prisma-airs-scan'] = fake.action(world, fake.allow())
    steps.request(ctx, settings(), core)
    t.eq(#world.scans, 0)
    local r = world.messages.response
    t.eq(r.status, 403)
    t.eq(r.headers:get('x-airs-blocked'), 'true')
    t.eq(r.headers:get('content-type'), 'application/json')
    t.eq(json.decode(r.body:read()).error.message, 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.')
    t.eq(world.vars.prismaAirsStop, 'true')
    t.eq(json.decode(lines(world)[1]).format, 'unknown')
end

-- A chat body with a top-level system member is another API's request: it is refused at the request whatever onScanError or
-- failOpen say, and the reply step writes the refusal again.
function S.another_apis_request_is_refused_with_onScanError_allow_and_failOpen()
    local _, world = run_both('AIRSIBM-MARKER card ' .. CARD, model_reply('model text'), { fake.allow(), fake.allow() },
                              { extra = { system = '' }, settings = { onScanError = 'allow', failOpen = true } })
    t.eq(#world.scans, 0, 'neither leg is scanned')
    t.eq(world.vars.prismaAirsStop, 'true')
    local r = world.messages.response
    t.eq(r.status, 403)
    t.eq(r.headers:get('x-airs-kind'), 'refused')
    t.hasnt(r.body:read(), 'model text')
    t.eq(json.decode(r.body:read()).error.message, 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.')
    t.eq(json.decode(lines(world)[1]).route, 'refuse')
end

-- A body Nano hands over already parsed has no raw text: duplicate keys can't be seen and a mask becomes a block. The log
-- line says so, since nothing else shows which of the two reads ran.
function S.a_body_nano_parsed_itself_is_noted_in_the_log()
    local NOTE = "its body came parsed, with no raw text: duplicate keys can't be seen, and a mask becomes a block"
    local tbl = { model = 'gpt-test', messages = { { role = 'user', content = 'hello' } } }
    local _, world = run_request('hello', fake.allow(), { read_as = 'table', table = tbl })
    t.eq(json.decode(lines(world)[1]).note, NOTE)
    local _, w2 = run_request('hello', fake.allow())
    t.eq(json.decode(lines(w2)[1]).note, '', 'a body read as text has no such note')
    local _, w3 = run_request('x', fake.allow(), { read_as = 'table', table = { model = 'gpt-test', messages = 'x' } })
    t.eq(json.decode(lines(w3)[1]).note, NOTE .. '; Prisma AIRS could not inspect this request (messages is not a list), so it was not forwarded.',
         'a refusal keeps its reason')
    local reply = { id = 'r', object = 'chat.completion', choices = { { index = 0, message = { role = 'assistant', content = 'there' } } } }
    local _, w4 = run_both('hi', reply, { fake.allow(), fake.allow() })
    t.eq(json.decode(lines(w4)[1]).note, '')
    t.eq(json.decode(lines(w4)[2]).note, NOTE, 'the reply leg too')
    local _, w5 = run_both('hi', { error = { message = 'x' } }, { fake.allow() }, { status = 500 })
    t.eq(json.decode(lines(w5)[2]).note, NOTE .. '; a non-2xx reply is not scanned')
end

-- A refused reply keeps the headers the model sent, except Content-Encoding, Content-Length and Transfer-Encoding: they
-- describe the model's body, not the refusal's.
function S.a_reply_refusal_keeps_the_models_headers()
    local function model_headers(extra)
        local h = { ['Content-Type'] = 'application/json', ['x-request-id'] = 'req_123', ['x-ratelimit-remaining-requests'] = '99',
                    ['openai-processing-ms'] = '12', ['Content-Length'] = '120', ['Transfer-Encoding'] = 'chunked' }
        for k, v in pairs(extra or {}) do h[k] = v end
        return h
    end
    local function kept(r, kind)
        t.eq(r.headers:get('x-airs-blocked'), 'true')
        t.eq(r.headers:get('x-airs-kind'), kind)
        t.eq(r.headers:get('x-request-id'), 'req_123')
        t.eq(r.headers:get('x-ratelimit-remaining-requests'), '99')
        t.eq(r.headers:get('openai-processing-ms'), '12')
        t.eq(r.headers:get('content-type'), 'application/json')
        for _, n in ipairs({ 'content-encoding', 'content-length', 'transfer-encoding' }) do t.eq(r.headers:get(n), nil, n) end
    end
    local _, w1 = run_both('hi', model_reply('the card is ' .. CARD), { fake.allow(), fake.block('response') }, { reply_headers = model_headers() })
    kept(w1.messages.response, 'block')
    t.hasnt(w1.messages.response.body:read(), CARD)
    -- a compressed reply is refused, and the refusal must not say it is compressed
    local _, w2 = run_both('hi', 'not readable', { fake.allow() }, { reply_headers = model_headers({ ['Content-Encoding'] = 'gzip' }) })
    kept(w2.messages.response, 'refused')
    -- the request step's refusal written again after a stop step that did not stop
    local _, w3 = run_both('card ' .. CARD, model_reply('model text'), { fake.block() }, { reply_headers = model_headers({ ['Content-Encoding'] = 'gzip' }) })
    kept(w3.messages.response, 'block')
    -- the request leg's answer has the refusal's headers alone: there is no model reply yet
    local _, w4 = run_request('card ' .. CARD, fake.block())
    t.eq(w4.messages.response.headers:all(), { ['x-airs-blocked'] = 'true', ['x-airs-kind'] = 'block', ['x-airs-category'] = 'malicious',
                                               ['x-airs-scan-id'] = 's1', ['content-type'] = 'application/json' })
end

-- Prisma AIRS's HTTP 400 about a field of the scan request itself stops the call on both legs, whatever onScanError and
-- failOpen say. Monitor mode lets it go on and logs a failure.
function S.a_400_about_the_scan_requests_own_fields_stops_the_call_on_both_legs()
    local own = { status = 400, body = '{"error":{"message":"\\"app user name too long\\"\\n"}}' }
    local open = { onScanError = 'allow', failOpen = true }
    local _, world = run_request('hello', own, { settings = open })
    t.eq(world.vars.prismaAirsStop, 'true')
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'failure')
    t.eq(refusal_text(world), 'Prisma AIRS could not scan this request, so it was not forwarded.')
    t.hasnt(lines(world)[1], 'app user name', 'its text is never logged')
    local _, w2 = run_both('hi', model_reply('model text'), { fake.allow(), own }, { settings = open })
    t.eq(refusal_text(w2), 'Prisma AIRS could not scan this response, so it was withheld.')
    t.hasnt(w2.messages.response.body:read(), 'model text')
    local _, w3 = run_request('hello', own, { settings = { enforcementMode = 'monitor' } })
    t.eq(w3.messages.response, nil, 'monitor mode changes nothing')
    t.eq(json.decode(lines(w3)[1]).outcome, 'failed_open')
end

-- The names the client sends in headers reach the scan only when Prisma AIRS takes them.
function S.a_user_or_agent_id_over_100_bytes_is_left_out_of_the_scan()
    local e51 = string.rep('\195\169', 51)
    local _, world = run_request('hello', fake.allow(), { headers = { ['X-User-Id'] = e51, ['X-Agent-ID'] = e51 } })
    local meta = json.decode(world.scans[1].body).metadata
    t.eq(meta.app_user, 'datapower-nano')
    t.eq(meta.agent_meta, nil)
end

-- An HTTP/2 request needs no Content-Length. A body Nano hands over as nothing is then refused, not passed as no body.
function S.a_body_that_reads_as_nothing_is_refused_without_a_content_length()
    for _, read_as in ipairs({ 'nil', 'string' }) do
        local ctx, world = stub.new({ vars = { prismaAirsApiKey = KEY },
            request = { headers = { ['content-type'] = 'application/json' }, body = read_as == 'string' and '' or chat('AIRSIBM-MARKER'), read_as = read_as } })
        world.actions['prisma-airs-scan'] = fake.action(world, fake.allow())
        steps.request(ctx, settings(), core)
        t.eq(#world.scans, 0)
        t.eq(world.vars.prismaAirsStop, 'true', read_as)
        t.eq(refusal_text(world), 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.')
    end
    local ctx, world = stub.new({ vars = { prismaAirsApiKey = KEY }, request = { headers = { ['content-length'] = '0' }, body = '' } })
    steps.request(ctx, settings(), core)
    t.eq(world.messages.response, nil, 'Content-Length: 0 says there is no body')
end

-- The reply leg's scan reads what a model puts outside the members the reader knows.
function S.reply_text_outside_the_known_members_is_scanned()
    local reply = '{"choices":[{"index":0,"message":{"role":"assistant","content":null,"reasoning_details":[{"type":"reasoning.text","text":"card ' .. CARD .. '"}]}}]}'
    local _, world = run_both('hi', reply, { fake.allow(), fake.block('response') })
    t.eq(#world.scans, 2)
    t.has(json.decode(world.scans[2].body).contents[1].response, CARD)
    t.hasnt(world.messages.response.body:read(), CARD)
    t.eq(world.messages.response.headers:get('x-airs-kind'), 'block')
end

return S
