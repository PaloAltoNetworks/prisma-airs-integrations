-- The glue (prisma_airs/krakend.lua) against a stand-in for KrakenD's Lua API (krakend_stub.lua): what each step reads,
-- what it sends to Prisma AIRS, what it writes back, what it raises, and what it logs. Both files load as KrakenD loads
-- them: joined into one chunk that leaves globals.
local t = require('t')
local stub = require('krakend_stub')
local fake = require('fake_airs')
local core, K = t.sources()
local json = core.json
local S = {}

local CARD = '4111 1111 1111 1111'
local KEY = 'lab-key-for-tests-0123456789abcdef'
local ENV = { PRISMA_AIRS_API_KEY = KEY }
local SCAN_URL = 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request'
local BLOCKED = 'Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: s1.'

local function settings(extra)
    local s = { currentProfile = 'lab-profile' }
    for k, v in pairs(extra or {}) do s[k] = v end
    return json.encode(s)
end
local function chat(text, extra)
    local b = { model = 'gpt-test', messages = json.array({ { role = 'user', content = text } }) }
    for k, v in pairs(extra or {}) do b[k] = v end
    return json.encode(b)
end
local function answer(text)
    return '{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"gpt-test","choices":[{"index":0,' ..
           '"message":{"role":"assistant","content":' .. json.encode(text) .. '},"finish_reason":"stop"}]}'
end
local JSON_HEADERS = { ['Content-Type'] = 'application/json' }
local function content(body) return json.decode(body).choices[1].message.content end
-- A Prisma AIRS that answers the prompt scan with a and the response scan with b.
local function by_leg(a, b)
    return function(call) return json.decode(call.body).contents[1].response ~= nil and b or a end
end
-- The request step's custom_error, or nil when it let the request through.
local function pre(s)
    local ok, e = pcall(K.pre, s or settings())
    if ok then return nil end
    if type(e) ~= 'table' or not e.custom_error then error(e, 0) end
    return e
end

-- ---- the request step ------------------------------------------------------------------------------------------

function S.pre_allow_keeps_body()
    local body = chat('hello')
    stub.run({ request = { body = body, headers = JSON_HEADERS }, env = ENV }, function(w)
        t.eq(pre(), nil)
        t.eq(w.req._body, body, 'unchanged')
        t.eq(#w.scans, 1)
        t.eq(w.scans[1].url, SCAN_URL)
        t.eq(w.scans[1].method, 'POST')
        t.eq(json.decode(w.scans[1].body).contents[1].prompt, 'hello')
        t.eq(type(prisma_airs_carry), 'table', 'the carry is left for the answer step')
    end)
end

function S.pre_mask_rewrites_body()
    local airs = fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}')
    stub.run({ request = { body = chat('my card ' .. CARD) }, env = ENV, airs = airs }, function(w)
        t.eq(pre(), nil)
        t.eq(json.decode(w.req._body).messages[1].content, 'my card XXXXXXXXXXXXXXXXXXX')
        t.hasnt(w.req._body, CARD)
    end)
end

function S.pre_block_raises_refusal()
    stub.run({ request = { body = chat('card ' .. CARD) }, env = ENV, airs = fake.block() }, function(w)
        local e = pre()
        t.ok(e, 'refused')
        t.eq(e.status, 200)
        t.eq(e.ctype, 'application/json')
        t.eq(content(e.msg), BLOCKED)
        t.hasnt(e.msg, CARD)
    end)
end

function S.pre_block_status_raises_an_openai_error()
    stub.run({ request = { body = chat('card ' .. CARD) }, env = ENV, airs = fake.block() }, function()
        local e = pre(settings({ blockStatus = '403' }))
        t.eq(e.status, 403)
        t.eq(json.decode(e.msg).error.message, BLOCKED)
    end)
end

function S.pre_stream_refused_without_scan()
    stub.run({ request = { body = chat('hello', { stream = true }) }, env = ENV }, function(w)
        local e = pre()
        t.ok(e, 'refused')
        t.eq(#w.scans, 0, 'no scan')
        t.eq(e.status, 200)
        t.eq(e.ctype, 'text/event-stream')
        t.has(e.msg, 'data: [DONE]')
    end)
end

function S.pre_missing_key_refused_even_fail_open()
    for _, env in ipairs({ {}, { PRISMA_AIRS_API_KEY = '' }, { PRISMA_AIRS_API_KEY = '   ' } }) do
        stub.run({ request = { body = chat('hello') }, env = env }, function(w)
            local e = pre(settings({ failOpen = true, onScanError = 'allow' }))
            t.ok(e, 'refused')
            t.eq(content(e.msg), core.config_message('PRISMA_AIRS_API_KEY'))
            t.eq(#w.scans, 0)
        end)
    end
end

function S.pre_bad_settings_refused()
    stub.run({ request = { body = chat('hello') }, env = ENV }, function(w)
        local e = pre('{"currentProfile":')
        t.ok(e, 'settings that are not JSON refuse')
        t.has(content(e.msg), 'Prisma AIRS is not configured correctly')
        t.eq(#w.scans, 0)
    end)
end

function S.pre_network_error_refused_unless_fail_open()
    local airs = { raise = 'Post "https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request": dial tcp: i/o timeout' }
    stub.run({ request = { body = chat('hello') }, env = ENV, airs = airs }, function(w)
        local e = pre()
        t.ok(e, 'refused')
        t.eq(content(e.msg), core.messages('request').failure)
        t.hasnt(e.msg, 'dial tcp', 'the error stays out of the refusal')
    end)
    local body = chat('hello')
    stub.run({ request = { body = body }, env = ENV, airs = airs }, function(w)
        t.eq(pre(settings({ failOpen = true })), nil, 'failOpen lets it through')
        t.eq(w.req._body, body)
    end)
end

-- failOpen passes a Prisma AIRS that can't be reached, not a scan the endpoint's time limit cut: KrakenD still sends a
-- response it has after the deadline, so failing open there would let the model's answer out unscanned.
local DEADLINE = 'Post "https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request": context deadline exceeded'
function S.a_scan_cut_by_the_deadline_is_refused_even_fail_open()
    stub.run({ request = { body = chat('hello') }, env = ENV, airs = { raise = DEADLINE } }, function(w)
        local e = pre(settings({ failOpen = true }))
        t.ok(e, 'the prompt is refused')
        t.eq(content(e.msg), core.messages('request').failure)
        local line = json.decode(w.logs[#w.logs])
        t.eq(line.outcome, 'failure')
        t.has(line.note, 'time ran out')
    end)
    for _, err in ipairs({ DEADLINE, 'Post "https://x": context canceled' }) do
        local a = answer('the model says ' .. CARD)
        stub.run({ request = { body = chat('hello') }, response = { status = 200, body = a, headers = JSON_HEADERS },
                   env = ENV, airs = by_leg(fake.allow(), { raise = err }) }, function(w)
            t.eq(pre(settings({ failOpen = true })), nil, 'the prompt scan allowed it')
            K.post(settings({ failOpen = true }))
            t.hasnt(w.resp._body, CARD, 'the answer is withheld')
            t.eq(content(w.resp._body), core.messages('response').failure)
            t.eq(w.resp:headers('X-Airs-Kind'), 'failure')
        end)
    end
end

function S.pre_airs_401_is_config()
    stub.run({ request = { body = chat('hello') }, env = ENV, airs = { status = 401, body = '' } }, function()
        local e = pre(settings({ failOpen = true, onScanError = 'allow' }))
        t.ok(e, 'no setting opens a key Prisma AIRS rejects')
        t.eq(content(e.msg), 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.')
    end)
end

function S.pre_airs_500_is_failure()
    stub.run({ request = { body = chat('hello') }, env = ENV, airs = { status = 500, body = 'oops' } }, function()
        local e = pre()
        t.ok(e, 'refused')
        t.eq(content(e.msg), core.messages('request').failure)
    end)
    stub.run({ request = { body = chat('hello') }, env = ENV, airs = { status = 500, body = 'oops' } }, function()
        t.eq(pre(settings({ failOpen = true })), nil, 'failOpen lets it through')
    end)
end

function S.pre_oversize_body_refused_before_parse()
    local saved = core.MAX_BODY
    local ok, err = pcall(function()
        core.MAX_BODY = 1000
        stub.run({ request = { body = chat(string.rep('a', 2000)) }, env = ENV }, function(w)
            local e = pre()
            t.ok(e, 'refused')
            t.eq(content(e.msg), 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.')
            t.eq(#w.scans, 0)
        end)
    end)
    core.MAX_BODY = saved
    if not ok then error(err, 0) end
end

function S.pre_drops_accept_encoding()
    stub.run({ request = { body = chat('hello'), headers = { ['Accept-Encoding'] = 'gzip' } }, env = ENV }, function(w)
        t.eq(pre(), nil)
        t.eq(w.req:headers('Accept-Encoding'), '', 'the model answers uncompressed, so the answer step can read it')
    end)
end

-- ---- the answer step -------------------------------------------------------------------------------------------

local function both(spec, settings_text, fn)
    stub.run(spec, function(w)
        local e = pre(settings_text)
        t.eq(e, nil, 'the request step let it through')
        K.post(settings_text or settings())
        fn(w)
    end)
end

function S.post_allow_keeps_answer()
    local a = answer('Hi there')
    both({ request = { body = chat('hello') }, response = { status = 200, headers = { ['Content-Type'] = 'application/json', ['Content-Length'] = tostring(#a) }, body = a }, env = ENV },
         nil, function(w)
        t.eq(w.resp._body, a)
        t.eq(w.resp._status, 200)
        t.eq(w.resp:headers('Content-Length'), tostring(#a), 'an unchanged answer keeps its length')
        t.eq(#w.scans, 2)
        local sent = json.decode(w.scans[2].body).contents[1]
        t.eq(sent.response, 'Hi there')
        t.eq(sent.prompt, 'hello', 'the prompt came from the request step, through the carry')
    end)
end

function S.post_mask_drops_length_headers()
    local a = answer('your card ' .. CARD)
    local airs = by_leg(fake.allow(), fake.allow(',"response_masked_data":{"data":"your card XXXXXXXXXXXXXXXXXXX"}'))
    both({ request = { body = chat('hello') },
           response = { status = 200, body = a, headers = { ['Content-Type'] = 'application/json', ['Content-Length'] = tostring(#a),
                                                            ['Content-Encoding'] = 'identity', ['Transfer-Encoding'] = 'chunked' } },
           env = ENV, airs = airs }, nil, function(w)
        t.eq(content(w.resp._body), 'your card XXXXXXXXXXXXXXXXXXX')
        t.eq(w.resp:headers('Content-Length'), '', 'a changed body loses the model length')
        t.eq(w.resp:headers('Content-Encoding'), '')
        t.eq(w.resp:headers('Transfer-Encoding'), '')
    end)
end

function S.post_block_sets_status_headers_body()
    local a = answer('your card ' .. CARD)
    both({ request = { body = chat('hello') }, response = { status = 200, body = a, headers = { ['Content-Type'] = 'application/json', ['Content-Length'] = tostring(#a) } },
           env = ENV, airs = by_leg(fake.allow(), fake.block('response')) }, nil, function(w)
        t.eq(w.resp._status, 200)
        t.eq(content(w.resp._body), 'Response blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: s1.')
        t.hasnt(w.resp._body, CARD)
        t.eq(w.resp:headers('X-Airs-Blocked'), 'true')
        t.eq(w.resp:headers('X-Airs-Kind'), 'block')
        t.eq(w.resp:headers('X-Airs-Scan-Id'), 's1')
        t.eq(w.resp:headers('Content-Type'), 'application/json')
        t.eq(w.resp:headers('Content-Length'), '')
    end)
end

function S.header_names_are_read_as_go_keeps_them()
    t.eq(K.canonical('content-type'), 'Content-Type', "KrakenD's answer finds a header only by this name")
    t.eq(K.canonical('X-USER-ID'), 'X-User-Id')
    t.eq(K.canonical('x-airs-scan-id'), 'X-Airs-Scan-Id')
end

function S.post_reads_the_answer_content_type()
    both({ request = { body = chat('hello') }, response = { status = 200, body = 'data: x\n\n', headers = { ['Content-Type'] = 'text/event-stream' } }, env = ENV },
         settings({ onScanError = 'allow' }), function(w)
        t.eq(#w.scans, 1, 'an event stream is not scanned: the step read its Content-Type')
        t.eq(w.resp._body, 'data: x\n\n', 'onScanError=allow lets it through')
    end)
end

function S.post_model_error_passes_unscanned()
    local err = '{"error":{"message":"rate limited","type":"rate_limit"}}'
    both({ request = { body = chat('hello') }, response = { status = 429, body = err, headers = JSON_HEADERS }, env = ENV }, nil, function(w)
        t.eq(w.resp._status, 429)
        t.eq(w.resp._body, err, 'a non-2xx reply passes unscanned')
        t.eq(#w.scans, 1)
    end)
end

function S.post_non_json_answer_refused()
    both({ request = { body = chat('hello') }, response = { status = 200, body = 'not json at all', headers = JSON_HEADERS }, env = ENV }, nil, function(w)
        t.eq(w.resp._status, 200)
        t.has(content(w.resp._body), 'so it was withheld')
        t.eq(w.resp:headers('X-Airs-Blocked'), 'true')
    end)
end

function S.post_without_the_request_step_refuses()
    stub.run({ response = { status = 200, body = answer('hi'), headers = JSON_HEADERS }, env = ENV }, function(w)
        K.post(settings())
        t.eq(w.resp:headers('X-Airs-Blocked'), 'true', 'nothing says what was asked, so the answer is withheld')
        t.eq(#w.scans, 0)
    end)
end

-- ---- both ------------------------------------------------------------------------------------------------------

-- KrakenD splits a custom_error at each ' || ': the model name a client chooses (echoed in the refusal) must never add a
-- part, so it can't set the status or the content type, or cut the body; two separators sharing a space included.
function S.refusal_never_contains_separator()
    local models = { 'gpt || 500 || text/html', 'review || || x', 'a || || || b', 'w || || 200 || || text/html;' }
    for _, model in ipairs(models) do
        for _, stream in ipairs({ false, true }) do
            local extra = { model = model }
            if stream then extra.stream = true end
            stub.run({ request = { body = chat('card ' .. CARD, extra) }, env = ENV, airs = fake.block() }, function()
                local e = pre(stream and settings() or nil)
                local parts = stub.unpack_error(e.packed)
                t.eq(#parts, 3, 'KrakenD reads back exactly a message, a status and a type: ' .. model)
                t.eq(parts[2], '200')
                t.eq(parts[3], stream and 'text/event-stream' or 'application/json')
                t.hasnt(parts[1], '|', 'no bar at all in the body')
                if not stream then t.eq(json.decode(parts[1]).model, model, 'the JSON still reads as the client sent it') end
            end)
        end
    end
end

-- A model name of any length is echoed cut to 100 characters, and the refusal takes linear time: gopher-lua's gsub
-- rebuilds the whole text once per match, so escaping a long name of separators took minutes.
function S.a_long_model_name_is_cut_and_refused_quickly()
    local model = string.rep(' || ', 80000)
    stub.run({ request = { body = chat('hello', { model = model, stream = true }) }, env = ENV }, function()
        local t0 = os.clock()
        local e = pre()
        t.ok(os.clock() - t0 < 0.5 * t.SLOW, 'refused in ' .. (os.clock() - t0) .. ' s')
        local parts = stub.unpack_error(e.packed)
        t.eq(#parts, 3)
        t.ok(#parts[1] < 2000, 'the body holds at most 100 characters of the name, twice')
    end)
end

function S.refusal_keeps_utf8()
    local model = 'mod\195\168le-\226\130\172'
    stub.run({ request = { body = chat('card ' .. CARD, { model = model }) }, env = ENV, airs = fake.block() }, function()
        t.eq(json.decode(pre().msg).model, model)
    end)
end

-- Each log line is one write, never print: gopher-lua's print writes the line and its newline separately, so lines of
-- concurrent requests ran together.
function S.each_log_line_is_one_write()
    local a = answer('hi')
    local w = stub.run({ request = { body = chat('hello') }, response = { status = 200, body = a, headers = JSON_HEADERS },
                         env = ENV }, function() t.eq(pre(), nil); K.post(settings()) end)
    t.eq(w.prints, 0, 'print is never used')
    t.eq(#w.writes, 2, 'a line for each step')
    for _, s in ipairs(w.writes) do
        t.ok(s, 'one argument, so one write')
        t.eq(string.sub(s, -1), '\n')
        t.ok(not string.find(string.sub(s, 1, -2), '\n', 1, true), 'one line')
        t.eq(json.decode(string.sub(s, 1, -2)).v, 'panw-airs-krakend1')
    end
end

function S.logs_hold_no_text_key_or_profile()
    local w = stub.run({ request = { body = chat('secret words ' .. CARD) }, env = ENV, airs = fake.block() }, function() pre() end)
    t.eq(#w.logs, 1)
    local line = w.logs[1]
    t.eq(json.decode(line).v, 'panw-airs-krakend1')
    t.eq(json.decode(line).outcome, 'block')
    for _, s in ipairs({ CARD, KEY, 'lab-profile', 'secret words' }) do t.hasnt(line, s) end
end

-- ---- an error inside the guard -----------------------------------------------------------------------------------
-- A step that fails inside the guard (an error neither the core nor the glue expects, like the nil pointer panic a read
-- after http_response's close gave) answers with the core's backstop: HTTP 503, a plain JSON error, kind failure. Never
-- KrakenD's own error text, which return_error_msg hands the client with Lua or Go internals in it, and never the
-- model's answer. The log line names the error's first line only.
local PANIC = stub.NIL_DEREF .. '\ngoroutine 44 [running]:\ngithub.com/yuin/gopher-lua.(*LState).PCall.func1()'
local function with_fault(name, fn)
    local saved = core[name]
    core[name] = function() error(PANIC, 0) end
    local ok, err = pcall(fn)
    core[name] = saved
    if not ok then error(err, 0) end
end

function S.pre_internal_error_is_the_backstop()
    with_fault('read_request', function()
        stub.run({ request = { body = chat('hello') }, env = ENV }, function(w)
            local e = pre()
            t.ok(e, 'refused with a custom_error')
            t.eq(e.status, 503)
            t.eq(e.ctype, 'application/json')
            t.eq(e.msg, core.BACKSTOP.body)
            t.hasnt(e.packed, 'goroutine')
            t.eq(#w.scans, 0)
            t.eq(prisma_airs_carry.answered, true)
            local line = json.decode(w.logs[#w.logs])
            t.eq(line.v, 'panw-airs-krakend1')
            t.eq(line.leg, 'request')
            t.eq(line.outcome, 'failure')
            t.eq(line.kind, 'failure')
            t.has(line.note, stub.NIL_DEREF)
            t.hasnt(line.note, 'goroutine', 'only the first line of the error')
        end)
    end)
end

function S.post_internal_error_is_the_backstop()
    local a = answer('the model says ' .. CARD)
    stub.run({ request = { body = chat('hello') }, response = { status = 200, body = a, headers = JSON_HEADERS }, env = ENV },
             function(w)
        t.eq(pre(), nil)
        with_fault('read_reply', function() K.post(settings()) end)
        t.eq(w.resp._status, 503)
        t.eq(w.resp._body, core.BACKSTOP.body)
        t.hasnt(w.resp._body, CARD)
        t.eq(w.resp:headers('X-Airs-Kind'), 'failure')
        t.eq(w.resp:headers('Content-Type'), 'application/json')
        local line = json.decode(w.logs[#w.logs])
        t.eq(line.leg, 'response')
        t.eq(line.outcome, 'failure')
        t.hasnt(line.note, 'goroutine')
    end)
end

-- KrakenD never runs the answer step after a refused request step (custom_error ends the call before the model). If it
-- ever did, the model's answer still must not go out: the request step's refusal goes in its place.
function S.post_after_a_refused_request_writes_the_refusal()
    local a = answer('your card ' .. CARD)
    stub.run({ request = { body = chat('card ' .. CARD) }, response = { status = 200, body = a, headers = JSON_HEADERS },
               env = ENV, airs = fake.block() }, function(w)
        t.ok(pre(), 'the request step refused')
        K.post(settings())
        t.hasnt(w.resp._body, CARD)
        t.eq(content(w.resp._body), BLOCKED)
        t.eq(w.resp:headers('X-Airs-Blocked'), 'true')
        t.eq(#w.scans, 1, 'no answer scan')
    end)
end

function S.scan_sends_key_in_plain_table()
    stub.run({ request = { body = chat('hello') }, env = ENV }, function(w)
        pre()
        t.eq(w.scans[1].headers['x-pan-token'], KEY)
        t.eq(w.scans[1].headers['content-type'], 'application/json')
    end)
end

return S
