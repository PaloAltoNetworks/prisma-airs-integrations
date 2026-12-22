-- Prisma AIRS for the IBM DataPower Nano Gateway: the two steps. Thin glue between Nano's documented LuaScript API
-- (context:get, get_message, create_message, run_action; messages' status, headers and body) and the core. Each step
-- writes its outcome into Nano's messages; the stop step after the request step returns a refusal it marked.
local S = {}

S.SCAN_ACTION = 'prisma-airs-scan'                  -- the Invoke this step runs, from its actions map
S.SCAN_IN, S.SCAN_OUT = 'prismaAirsScanRequest', 'prismaAirsScanResponse'
S.CARRY = 'prismaAirsCarry'                         -- what the request step leaves for the reply step
S.KEY_VAR = 'prismaAirsApiKey'                      -- written by the Set policy prisma-airs-key
S.STOP_HEADER = 'x-airs-blocked'                    -- on the response message: the stop step returns it
S.STOP_VAR = 'prismaAirsStop'                       -- the same mark as a variable, for a stop step that tests one

-- A body as the core takes it: text, a table Nano parsed itself, or nil. A Buffer is read as text; anything else the
-- core can't read comes back as false, which it refuses.
local function readable(v)
    local tv = type(v)
    if v == nil or tv == 'string' then return v end
    if tv == 'table' or tv == 'userdata' then
        local ok, s = pcall(function() return v:tostring() end)
        if ok and type(s) == 'string' then return s end
        if tv == 'table' then return v end
    end
    return false
end
local function read_body(msg)
    if not msg then return nil end
    local ok, v = pcall(function() return msg.body:read() end)
    if not ok then return false end                 -- IBM: read() throws when the message is not loaded or parsed
    return readable(v)
end

-- Write an answer into the response message: status, headers, body. On the request leg there is no reply yet, so the
-- headers are the answer's alone. On the reply leg (keep) the model's headers stay, less those that describe the model's
-- body rather than this one: Content-Encoding, Content-Length and Transfer-Encoding.
local MODEL_BODY_HEADERS = { 'content-encoding', 'content-length', 'transfer-encoding' }
function S.answer(context, r, keep)
    local m = context:create_message('response')
    m.status = r.status
    if keep then
        for _, name in ipairs(MODEL_BODY_HEADERS) do m.headers:set(name, nil) end
        for k, v in pairs(r.headers or {}) do m.headers:set(k, v) end
    else
        local h = {}
        for k, v in pairs(r.headers or {}) do h[k] = v end
        m.headers = h
    end
    m.body:write(r.body)
end

-- One Prisma AIRS scan through the Invoke: a message of its own carries the key and the body, and the answer comes back
-- in a message of its own, so the client's request and the response are never touched. The answer message is cleared
-- first, so the reply leg can't read the request leg's answer.
function S.scan(context, body, key, core)
    local m = context:create_message(S.SCAN_IN)
    m.headers = { ['x-pan-token'] = key, ['content-type'] = 'application/json', ['accept'] = 'application/json' }
    m.body:write(body)
    local out = context:create_message(S.SCAN_OUT)
    out.status = 0
    out.headers = {}
    out.body:write('')
    local ok = pcall(function() return context:run_action(S.SCAN_ACTION) end)
    if not ok then
        local j = core.judge(nil, '')
        j.note = 'no answer from Prisma AIRS (the scan step failed)'
        return j
    end
    local r = context:get_message(S.SCAN_OUT)
    local st = r and tonumber(r.status) or nil
    if st == 0 then st = nil end
    local text = read_body(r)
    return core.judge(st, text or '')
end

-- The key for the scan: missing or blank is a configuration problem whatever failOpen says.
local function key_of(context, core)
    local k = context:get(S.KEY_VAR)
    if type(k) ~= 'string' then return nil end
    k = core.trim(k)
    return k ~= '' and k or nil
end
local function scan_or_refuse(context, p, core)
    if p.route ~= 'scan' then return nil end
    local key = key_of(context, core)
    if not key then
        p.route = 'refuse'
        p.refuse = { kind = 'config', message = core.config_message(S.KEY_VAR) }
        return nil
    end
    return S.scan(context, p.scanBody, key, core)
end

-- The request step: scan the prompt, then let the request through, mask it, or answer the client and mark the answer.
function S.request(context, settings, core)
    local cfg = core.settings(settings)
    local req = context:get_message('request')
    -- Accept-Encoding is never forwarded, so the model's reply comes back uncompressed and the reply step can read it. A
    -- compressed reply is refused, or passes unscanned with onScanError=allow.
    if req then req.headers:set('accept-encoding', nil) end
    local function h(name) return req and req.headers:get(name) or nil end
    local p = core.read_request(read_body(req), h, cfg)
    -- An offer of HTTP/2 over plain HTTP: taken off, so the backend can't take it up and carry on where no step sees it.
    if p.h2c then for _, name in ipairs({ 'upgrade', 'http2-settings' }) do req.headers:set(name, nil) end end
    local j = scan_or_refuse(context, p, core)
    local d = core.decide(p, j, cfg)
    if d.action == 'mask' then
        req.body:write(d.body)
    elseif d.action == 'refuse' then
        S.answer(context, d.refusal)
        context:set(S.STOP_VAR, 'true')
        d.carry.refusal = { status = d.refusal.status, headers = d.refusal.headers, body = d.refusal.body }
    end
    local c = context:create_message(S.CARRY)
    c.body:write(core.json.encode(d.carry))
    console.info('%s', core.log_line(p, d, nil))
end

-- The reply step: scan the reply with the prompt, then let it through, mask it, or replace it with the refusal.
function S.reply(context, settings, core)
    local cfg = core.settings(settings)
    local carry
    local text = read_body(context:get_message(S.CARRY))
    if type(text) == 'string' then carry = core.json.decode(text) elseif type(text) == 'table' then carry = text end
    if type(carry) == 'table' and carry.answered == true then
        -- The request step answered the client: a reply here means the stop step did not stop the call, so the answer is
        -- written again and the model's reply never reaches the client.
        if type(carry.refusal) == 'table' then S.answer(context, carry.refusal, true) end
        console.info('%s', core.log_line({ leg = 'response', mode = cfg.mode, format = carry.format == 'unknown' and 'unknown' or core.FORMAT,
                                            route = 'refuse', txnId = carry.txnId or '' },
                                   { mode = cfg.mode, route = 'refuse', stream = '', outcome = 'refused', kind = 'block', detections = '', scanId = '',
                                     airsStatus = '', chars = '', scans = '0', masked = false,
                                     note = 'the request step refused this call, but the call went on to the model' }, nil))
        return
    end
    local resp = context:get_message('response')
    local function h(name) return resp and resp.headers:get(name) or nil end
    local p = core.read_reply(read_body(resp), resp and resp.status or nil, h, carry, cfg)
    local j = scan_or_refuse(context, p, core)
    local d = core.decide(p, j, cfg)
    if d.action == 'mask' then
        resp.body:write(d.body)
    elseif d.action == 'refuse' then
        S.answer(context, d.refusal, true)
    end
    console.info('%s', core.log_line(p, d, nil))
end

return S
