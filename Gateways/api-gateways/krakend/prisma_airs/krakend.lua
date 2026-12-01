-- Prisma AIRS for KrakenD: the glue between KrakenD's Lua API (krakend-lua v3: request, response, http_response and
-- custom_error) and the core (core.lua, loaded first, which leaves prisma_airs_core). A protected endpoint's
-- modifier/lua-proxy runs prisma_airs.pre(settings) before the model and prisma_airs.post(settings) after it. KrakenD
-- runs both in one Lua VM per request, so the request step leaves what the answer step needs in a global,
-- prisma_airs_carry; nothing outlives the request. settings is the settings file's JSON, written in by the gateway's
-- configuration. Needs allow_open_libs (string, and os.getenv for the key).
local K = {}
prisma_airs = K

K.KEY_ENV = 'PRISMA_AIRS_API_KEY'               -- the environment variable that holds the Prisma AIRS API key
-- Headers that describe the model's body, not a body the answer step writes in its place.
local MODEL_BODY_HEADERS = { 'Content-Length', 'Content-Encoding', 'Transfer-Encoding' }

local function core() return prisma_airs_core end

-- One log line, in one write: gopher-lua's print writes the line and its newline separately, so the lines of concurrent
-- requests would run together.
local function log(line) io.write(line .. '\n') end

-- A header name as Go keeps it (Content-Type): KrakenD's answer finds a header only by that name.
local function canonical(name)
    local s = core().lower(name)
    return (s:gsub('^%l', string.upper):gsub('%-%l', string.upper))
end
K.canonical = canonical
-- name -> value for the core, from a KrakenD request or response.
local function reader(msg)
    return function(name)
        local ok, v = pcall(function() return msg:headers(canonical(name)) end)
        return ok and v or nil
    end
end
-- The body as text, or false when it can't be read (the core refuses that).
local function body_of(msg)
    local ok, v = pcall(function() return msg:body() end)
    if ok and type(v) == 'string' then return v end
    return false
end
-- The settings file's JSON as a table; anything else is a table the core refuses as 'the settings'.
local function settings_of(text)
    if type(text) == 'table' then return text end
    local v = type(text) == 'string' and core().json.decode(text) or nil
    return type(v) == 'table' and v or nil
end
-- The key, from the environment; missing or blank is a configuration problem whatever failOpen says.
local function key()
    local k = os.getenv(K.KEY_ENV)
    if type(k) ~= 'string' then return nil end
    k = core().trim(k)
    return k ~= '' and k or nil
end

-- One Prisma AIRS scan: an HTTPS POST from Lua. A network failure or a timeout is a Lua error, caught here; any HTTP
-- status is an answer, which the core judges (so a 401 or a 500 is never taken for an allow). The headers go as a
-- plain table of strings (KrakenD drops any other kind, and the key with it).
function K.scan(url, body, k)
    local c = core()
    local ok, r = pcall(http_response.new, url, 'POST', body,
                        { ['x-pan-token'] = k, ['content-type'] = 'application/json', ['accept'] = 'application/json' })
    if not ok or r == nil then
        local j = c.judge(nil, '')
        local e = tostring(r)
        if not ok and (string.find(e, 'deadline exceeded', 1, true) or string.find(e, 'context canceled', 1, true) or
                       string.find(e, 'request canceled', 1, true)) then
            -- The call carries the request's context: the endpoint's time ran out, or the client left (Go's words for both).
            j.cut = true
            j.note = "the endpoint's time ran out during the Prisma AIRS call"
        else
            j.note = 'no answer from Prisma AIRS (the call failed)'
        end
        return j
    end
    -- The status, then the body, and no close: body() reads the answer once and closes it, and close() drops the whole
    -- response, so any read after it is a nil pointer panic inside KrakenD.
    local oks, status = pcall(function() return r:statusCode() end)
    local okb, text = pcall(function() return r:body() end)
    return c.judge(oks and tonumber(status) or nil, okb and type(text) == 'string' and text or '')
end

local function scan_or_refuse(p, cfg)
    if p.route ~= 'scan' then return nil, nil end
    local k = key()
    if not k then
        p.route = 'refuse'
        p.refuse = { kind = 'config', message = core().config_message(K.KEY_ENV) }
        return nil, nil
    end
    local t0 = os.clock()
    local j = K.scan(cfg.scanUrl, p.scanBody, k)
    local ms = math.floor((os.clock() - t0) * 1000 + 0.5)
    if j.cut then
        -- failOpen passes a Prisma AIRS that can't be reached, never a scan cut short: KrakenD still sends a response it
        -- has after the deadline, so the model's answer would go out unscanned.
        p.route = 'refuse'
        p.refuse = { kind = 'failure', message = core().messages(p.leg).failure }
        p.note = j.note .. '; refused whatever failOpen says'
        return nil, ms
    end
    return j, ms
end

-- custom_error packs message || status || content type into one error that KrakenD splits at each ' || ', so the body
-- carries no '|' at all: each is written as \u007c, which reads back as '|' (in a refusal, '|' only ever sits inside a JSON
-- string; an event stream's framing has none). A find loop, not gsub: gopher-lua's gsub rebuilds the whole text once per
-- match.
local function unsplittable(body)
    if not string.find(body, '|', 1, true) then return body end
    local parts, i = {}, 1
    while true do
        local a = string.find(body, '|', i, true)
        if not a then break end
        parts[#parts + 1] = string.sub(body, i, a - 1)
        i = a + 1
    end
    parts[#parts + 1] = string.sub(body, i)
    return core().concat(parts, '\\u007c')
end

-- The log line of a step that failed inside the guard: the error's first line only (a Go panic carries a stack after it).
local function failed_line(leg, err)
    local first = string.match(tostring(err), '^[^\n]*') or ''
    if #first > 200 then first = string.sub(first, 1, 200) end
    local c = core()
    return c.json.encode(c.json.ordered({ 'v', 'leg', 'outcome', 'kind', 'note' }, {
        v = c.VERSION, leg = leg, outcome = 'failure', kind = 'failure', note = 'the ' .. leg .. ' step failed: ' .. first }))
end

local function pre_step(settings)
    local c = core()
    local cfg = c.settings(settings_of(settings))
    local req = request.load()
    pcall(function() req:headers('Accept-Encoding', nil) end)       -- the model answers uncompressed, for the answer step
    local p = c.read_request(body_of(req), reader(req), cfg)
    local j, ms = scan_or_refuse(p, cfg)
    local d = c.decide(p, j, cfg)
    if d.action == 'refuse' then d.carry.refusal = d.refusal end   -- what the answer step writes, if it ever runs
    prisma_airs_carry = d.carry
    log(c.log_line(p, d, ms))
    if d.action == 'mask' then req:body(d.body) end
    return d
end

-- The request step: scan the prompt, then let the request through, mask it, or refuse it (a custom_error, which ends
-- the call before the model; its body reaches the client only with the router's return_error_msg). An error inside the
-- step refuses with the core's backstop (HTTP 503), so KrakenD's own error text never reaches the client.
function K.pre(settings)
    local ok, d = pcall(pre_step, settings)
    if not ok then
        local b = core().BACKSTOP
        prisma_airs_carry = { answered = true, refusal = b }
        log(failed_line('request', d))
        custom_error(unsplittable(b.body), b.status, b.contentType)
    elseif d.action == 'refuse' then
        custom_error(unsplittable(d.refusal.body), d.refusal.status, d.refusal.contentType)
    end
end

-- Write an answer over the model's: status, headers, body. The model's body headers go, as the body changed.
local function write_answer(resp, refusal, body)
    for _, name in ipairs(MODEL_BODY_HEADERS) do resp:headers(name, nil) end
    if refusal then
        resp:statusCode(refusal.status)
        for k, v in pairs(refusal.headers or {}) do resp:headers(k, v) end
        resp:body(refusal.body)
    else
        resp:body(body)
    end
end

local function post_step(settings, resp)
    local c = core()
    local cfg = c.settings(settings_of(settings))
    local carry = prisma_airs_carry
    if type(carry) == 'table' and carry.answered == true then
        -- The request step refused this call, so the model should not have answered; its answer never goes out.
        write_answer(resp, type(carry.refusal) == 'table' and carry.refusal or c.BACKSTOP)
        return
    end
    local p = c.read_reply(body_of(resp), resp:statusCode(), reader(resp), carry, cfg)
    local j, ms = scan_or_refuse(p, cfg)
    local d = c.decide(p, j, cfg)
    log(c.log_line(p, d, ms))
    if d.action == 'mask' then
        write_answer(resp, nil, d.body)
    elseif d.action == 'refuse' then
        write_answer(resp, d.refusal)
    end
end

-- The answer step: scan the answer with the prompt, then let it through, mask it, or put the refusal in its place. An
-- error inside the step puts the core's backstop (HTTP 503) in place of the answer.
function K.post(settings)
    local resp = response.load()
    local ok, err = pcall(post_step, settings, resp)
    if not ok then
        log(failed_line('response', err))
        write_answer(resp, core().BACKSTOP)
    end
end
