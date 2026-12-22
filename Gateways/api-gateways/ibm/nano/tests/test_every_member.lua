-- A marker put anywhere in a message of a scanned role, or in a reply: in a sentence, as one word, as a member's name, right
-- after a line break or a terminal's colour code (a real one, or one written in JSON inside a text), or as a card number
-- written as a number or as a name. It is in the scan, with no letter, digit or _ run into it, or the body is refused. Two exceptions, listed here by
-- their place: what the API itself leaves no text in (log probabilities, the request's settings sent back), and one single
-- word where the API puts a word of its own (an id, a kind, a time). And no refusal or log line repeats it. The bodies are
-- random, in the shapes a backend or a client might send and in many it would not; the seed is fixed, so every run tries the
-- same ones.
local t = require('t')
local core = require('core')
local json = core.json

local S = {}
local MARK = 'AIRSIBM-MARKER'
local BODIES = 12000
local NAMED = { 'a name that holds the ' .. MARK, '4111111111111111' }  -- names that are text: more than a plain word, an id number
local FORMS = { MARK, 'so ' .. MARK .. ' is here', 4111111111111111, 'a line\n' .. MARK, 'a tab\t' .. MARK, '{"a":"a line\\n' .. MARK .. '"}',
                '{"a":"a line\\r\\n' .. MARK .. '\\/"', 'a \27[01;31m' .. MARK .. '\27[m', '{"a":"a \\u001b[1m' .. MARK .. '"}' }                          -- the first is one word
local NAMES = { 'content', 'text', 'refusal', 'type', 'role', 'name', 'reasoning', 'reasoning_content', 'reasoning_details', 'audio', 'transcript', 'data', 'annotations',
                'context', 'tool_calls', 'function_call', 'function', 'custom', 'arguments', 'input', 'message', 'delta', 'choices', 'citations', 'output_text', 'parts',
                'file', 'image_url', 'url', 'logprobs', 'tokens', 'id', 'index', 'usage', 'model', 'finish_reason', 'tool_call_id', 'source', 'input_audio', 'format',
                'expires_at', 'object', 'created', 'other', 'cache_control', 'stop_reason', 'provider', 'metadata', 'tools', 'signature' }
local TYPES = { 'text', 'refusal', 'input_text', 'output_text', 'image_url', 'file', 'input_audio', 'thinking', 'document', 'function', 'custom' }
local CALL = { 'tool_calls[].id', 'tool_calls[].index', 'tool_calls[].type' }
local SKIPPED = { request = {}, reply = { 'metadata', 'tools', 'choices[].logprobs' }, error = { 'message', 'detail', 'error.message', 'error.detail', 'error.innererror' } }
local WORDS = {
    request = { 'messages[].id', 'messages[].tool_call_id', 'messages[].cache_control', 'messages[].content[].cache_control' },
    reply = { 'usage', 'choices[].index', 'choices[].finish_reason', 'choices[].stop_reason', 'choices[].message.id', 'choices[].message.content[].cache_control',
              'choices[].message.audio.id', 'choices[].message.audio.format', 'choices[].message.audio.expires_at' },
    error = { 'type', 'code', 'object', 'error.type', 'error.code', 'error.param' },
}
for _, c in ipairs(CALL) do
    table.insert(WORDS.request, 'messages[].' .. c)
    table.insert(WORDS.reply, 'choices[].message.' .. c)
end
local function within(path, list)
    for _, q in ipairs(list) do
        if path == q or path:sub(1, #q + 1) == q .. '.' or path:sub(1, #q + 2) == q .. '[]' then return true end
    end
    return false
end

local function pick(list) return list[math.random(#list)] end
-- The usual shapes of some members, so that the places a reader knows come up often: their names, or a list of such.
local SHAPES = { tool_calls = { true, 'id', 'function', 'custom', 'other' }, ['function'] = { false, 'name', 'arguments', 'other' }, custom = { false, 'name', 'input' },
                 function_call = { false, 'name', 'arguments' }, audio = { false, 'id', 'data', 'transcript', 'format', 'expires_at' }, content = { true, 'type', 'text', 'refusal', 'other', 'cache_control' } }
local value
local function shaped(depth, n, path, spots)
    local shape = SHAPES[n]
    if depth > 5 or not shape or math.random(3) == 1 then return value(depth, path, spots) end
    local order, o = {}, {}
    for i = 2, #shape do
        local k = shape[i]
        if math.random(3) > 1 then order[#order + 1] = k; o[k] = k == 'type' and pick(TYPES) or shaped(depth + 1, k, path .. (shape[1] and '[].' or '.') .. k, spots) end
    end
    o = json.ordered(order, o)
    return shape[1] and json.array({ o }) or o
end
-- A random value at path; each string is a { path = ... } in spots until one of them gets the marker, and so is a name here
-- and there, as { path = ..., name = <the name it stands under until then> }.
function value(depth, path, spots)
    local k = math.random(depth > 4 and 5 or 9)
    if k <= 3 then spots[#spots + 1] = { path = path }; return spots[#spots] end
    if k == 4 then return json.null end
    if k == 5 then return math.random(9) end
    if k <= 7 then
        local order, o = {}, {}
        for _ = 1, math.random(0, 4) do
            local n = pick(NAMES)
            if o[n] == nil then
                order[#order + 1] = n
                o[n] = n == 'type' and math.random(3) > 1 and pick(TYPES) or shaped(depth + 1, n, path .. '.' .. n, spots)
            end
        end
        if math.random(4) == 1 then
            local n = 'name_' .. #spots
            spots[#spots + 1] = { path = path .. '.' .. n, name = n }
            order[#order + 1] = n
            o[n] = pick({ 1, 0.5, true, json.null, 'x' })
        end
        return json.ordered(order, o)
    end
    local a = {}
    for i = 1, math.random(0, 3) do a[i] = value(depth + 1, path .. '[]', spots) end
    return json.array(a)
end
-- v with the marker, in this form, at the chosen spot and other words at the others.
local function filled(v, chosen, form)
    if type(v) ~= 'table' or v == json.null then return v end
    if v.path and getmetatable(v) == nil then if v == chosen then return form end; return pick({ 'a', 'b c', '' }) end
    if json.is_array(v) then
        local a = {}
        for i = 1, #v do a[i] = filled(v[i], chosen, form) end
        return json.array(a)
    end
    local o, order = {}, json.keys(v)
    for i, k in ipairs(order) do
        local name = chosen.name == k and form or k
        order[i] = name
        o[name] = filled(rawget(v, k), chosen, form)
    end
    return json.ordered(order, o)
end
-- An object at path: a random one, or one that holds only member.
local function object(path, member, spots)
    local v = value(1, path, spots)
    if json.is_object(v) then return v end
    for i = #spots, 1, -1 do spots[i] = nil end
    return json.ordered({ member }, { [member] = value(2, path .. '.' .. member, spots) })
end

local cfg = core.settings({ currentProfile = 'test-profile', scanMessageRoles = 'system,assistant' })

local function check(leg, body_of, read)
    math.randomseed(20261216)
    local checked, scanned = 0, 0
    local function holds(s) return s and (s:find(MARK, 1, true) or s:find('4111111111111111', 1, true)) end
    -- in the text of the scan, with nothing run into it
    local function free(p)
        if not holds(p.scanBody) then return false end
        local c = json.decode(p.scanBody).contents[1]
        local s = ' ' .. (leg == 'request' and c.prompt or c.response or '')
        return s:find('[^%w_]' .. MARK:gsub('%-', '%%-')) ~= nil or s:find('[^%w_]4111111111111111') ~= nil
    end
    while checked < BODIES do
        local spots = {}
        local tree = body_of(spots)
        local chosen = #spots > 0 and pick(spots)
        local form = chosen and pick(chosen.name and NAMED or FORMS)
        -- an exception is drawn again, so every body is a check
        local at = chosen and chosen.path:gsub('^error[%[%]]*', 'error')        -- an error may be a list of them
        if chosen and at ~= 'error' and not within(at, SKIPPED[leg]) and not (form == MARK and within(at, WORDS[leg])) then
            checked = checked + 1
            local raw = json.encode_text(filled(tree, chosen, form))
            local p = read(raw)
            if free(p) then scanned = scanned + 1
            elseif p.route ~= 'refuse' then error('not scanned at ' .. chosen.path .. ' (' .. tostring(p.note) .. '): ' .. raw:sub(1, 400), 0) end
            if p.refuse and holds(p.refuse.message) then error('a refusal repeats it: ' .. p.refuse.message .. ': ' .. raw:sub(1, 400), 0) end
            local line = core.log_line(p, core.decide(p, core.judge(200, '{"action":"allow"}'), cfg), nil)
            if holds(line) then error('the log line repeats it: ' .. line .. ': ' .. raw:sub(1, 400), 0) end
        end
    end
    t.ok(scanned > BODIES / 2, 'the marker was scanned in ' .. scanned .. ' of ' .. BODIES .. ' bodies')
end

function S.a_marker_anywhere_in_a_message_is_scanned_or_the_request_refused()
    check('request', function(spots)
        local m = object('messages[]', 'content', spots)
        rawset(m, 'role', nil)
        local order = { 'role' }
        for _, k in ipairs(json.keys(m)) do order[#order + 1] = k end
        for i = #spots, 1, -1 do if spots[i].path:find('^messages%[%]%.role') then table.remove(spots, i) end end
        local o = { role = pick({ 'user', 'assistant', 'tool', 'system' }) }
        if math.random(6) == 1 then o.role = value(3, 'messages[].role', spots) end
        for k, v in pairs(m) do o[k] = v end
        return json.ordered({ 'messages' }, { messages = json.array({ json.ordered(order, o) }) })
    end, function(raw) return core.read_request(raw, nil, cfg) end)
end

function S.a_marker_anywhere_in_a_reply_is_scanned_or_the_reply_refused()
    local carry = { v = 1, format = 'openai-chat', stream = 'none', model = 'm', bodyModel = 'm', promptContext = '', promptVerdict = 'allow' }
    check('reply', function(spots)
        local ch = object('choices[]', 'message', spots)
        return json.ordered({ 'choices', 'other', 'citations', 'usage', 'metadata', 'tools' },
                            { choices = json.array({ ch }), other = value(2, 'other', spots), citations = value(2, 'citations', spots),
                              usage = value(3, 'usage', spots), metadata = value(3, 'metadata', spots), tools = value(3, 'tools', spots) })
    end, function(raw) return core.read_reply(raw, 200, nil, carry, cfg) end)
end

-- A reply outside 2xx: the provider's own words about the error are the exception, nothing else.
function S.a_marker_anywhere_in_an_error_reply_is_scanned_unless_it_is_the_providers_own_words()
    local carry = { v = 1, format = 'openai-chat', stream = 'none', model = 'm', bodyModel = 'm', promptContext = '', promptVerdict = 'allow' }
    local function object_of(path, names, spots, one)
        local order, o = {}, {}
        for _, k in ipairs(names) do
            if math.random(2) == 1 then order[#order + 1] = k; o[k] = one and one[k] and one[k](spots) or value(3, path .. k, spots) end
        end
        return json.ordered(order, o)
    end
    check('error', function(spots)
        return object_of('', { 'error', 'type', 'code', 'object', 'message', 'detail', 'choices', 'other' }, spots, { error = function(s)
            return math.random(4) == 1 and value(2, 'error', s)
                or object_of('error.', { 'message', 'type', 'code', 'param', 'detail', 'innererror', 'failed_generation', 'other' }, s)
        end })
    end, function(raw) return core.read_reply(raw, 400, nil, carry, cfg) end)
end

return S
