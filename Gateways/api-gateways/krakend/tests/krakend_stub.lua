-- A stand-in for KrakenD's Lua API (krakend-lua v3.0.0, as its source reads), for the glue's tests: request, response,
-- http_response and custom_error as globals, with os.getenv and print captured. What the glue relies on behaves as the
-- source does:
-- - request:headers(name) finds a name in any letter case; response:headers(name) finds it only as stored (Go keeps it
--   canonical, as Content-Type); headers(name, value) stores the canonical name, and a nil value deletes it;
-- - body() reads, body(text) replaces; response:statusCode(n) sets the status;
-- - http_response.new raises on a network failure (KrakenD turns the Go error into a Lua error), any HTTP status is an
--   answer, and its headers argument counts only as a plain table of strings;
-- - custom_error packs its arguments into one error: message || status || content type.
local M = {}

local function canonical(name)
    local s = string.lower(name)
    return (s:gsub('^%l', string.upper):gsub('%-%l', string.upper))
end
M.canonical = canonical

local function message_object(m, exact)
    local hdrs = {}
    for k, v in pairs(m.headers or {}) do hdrs[canonical(k)] = v end
    local obj = { _body = m.body or '', _headers = hdrs, _status = m.status or 200 }
    function obj:body(...)
        if select('#', ...) >= 1 then self._body = tostring((...)); return end
        return self._body
    end
    function obj:headers(name, ...)
        if select('#', ...) >= 1 then
            local v = ...
            self._headers[canonical(name)] = v ~= nil and tostring(v) or nil
            return
        end
        return self._headers[exact and name or canonical(name)] or ''
    end
    function obj:statusCode(...)
        if select('#', ...) >= 1 then self._status = tonumber((...)); return end
        return self._status
    end
    return obj
end

local NIL_DEREF = 'invalid memory address or nil pointer dereference'
M.NIL_DEREF = NIL_DEREF

M.http_response = {}
function M.http_response.new(url, method, body, headers)
    local w = M.world
    local call = { url = url, method = method, body = body, headers = {} }
    if type(headers) == 'table' then
        for k, v in pairs(headers) do if type(v) == 'string' then call.headers[k] = v end end
    end
    w.scans[#w.scans + 1] = call
    local a = w.airs
    if type(a) == 'function' then a = a(call) end
    if a.raise then error(a.raise, 0) end
    -- As krakend-lua's HttpResponse: body() reads the Go body once (and closes it) and keeps the text; close() sets the
    -- Go response to nil, so statusCode(), headers() or a first body() after it is a nil pointer panic.
    local r = { _status = a.status or 200, _body = a.body or '', _open = true }
    local function live(self) if not self._open then error(NIL_DEREF, 0) end end
    function r:statusCode() live(self); return self._status end
    function r:body()
        if self._read == nil then live(self); self._read = self._body end
        return self._read
    end
    function r:headers() live(self); return '' end
    function r:close() self._open = false end
    return r
end

function M.custom_error(msg, status, ctype)
    local packed = tostring(msg) .. ' || ' .. tostring(status) .. ' || ' .. tostring(ctype)
    error({ custom_error = true, packed = packed, msg = msg, status = status, ctype = ctype }, 0)
end

-- The parts KrakenD reads back from a custom_error: it splits the packed text at each separator.
function M.unpack_error(packed)
    local parts, i = {}, 1
    while true do
        local a, b = string.find(packed, ' || ', i, true)
        if not a then parts[#parts + 1] = string.sub(packed, i); return parts end
        parts[#parts + 1] = string.sub(packed, i, a - 1)
        i = b + 1
    end
end

local ALLOW = '{"action":"allow","category":"benign","scan_id":"s1","report_id":"r1","profile_name":"p"}'

-- spec: request = {body, headers}, response = {status, headers, body}, airs = {status, body} | {raise = text} |
-- function(call) -> one of those, env = {NAME = value}. run(spec, fn) installs it, calls fn(world), and restores the
-- globals whatever happens.
function M.run(spec, fn)
    local w = { scans = {}, logs = {}, writes = {}, prints = 0, env = spec.env or {},
                airs = spec.airs or { status = 200, body = ALLOW } }
    w.req = message_object(spec.request or {}, false)
    w.resp = message_object(spec.response or {}, true)
    M.world = w
    local saved = { request = request, response = response, http_response = http_response, custom_error = custom_error,
                    getenv = os.getenv, print = print, write = io.write }
    request = { load = function() return w.req end }
    response = { load = function() return w.resp end }
    http_response, custom_error = M.http_response, M.custom_error
    os.getenv = function(name) return w.env[name] end
    print = function(...)
        w.prints = w.prints + 1
        local parts = {}
        for i = 1, select('#', ...) do parts[i] = tostring((select(i, ...))) end
        w.logs[#w.logs + 1] = table.concat(parts, '\t')
    end
    -- io.write: each call is one write in gopher-lua (to os.Stdout), so writes records whether it got one argument (false
    -- when more: one write each); logs gets each complete line.
    io.write = function(...)
        local n = select('#', ...)
        local parts = {}
        for i = 1, n do parts[i] = tostring((select(i, ...))) end
        local text = table.concat(parts)
        w.writes[#w.writes + 1] = n == 1 and text or false
        local i = 1
        while true do
            local a = string.find(text, '\n', i, true)
            if not a then break end
            w.logs[#w.logs + 1] = string.sub(text, i, a - 1)
            i = a + 1
        end
        return io
    end
    prisma_airs_carry = nil
    local ok, err = pcall(fn, w)
    request, response, http_response, custom_error = saved.request, saved.response, saved.http_response, saved.custom_error
    os.getenv, print, io.write = saved.getenv, saved.print, saved.write
    prisma_airs_carry = nil
    if not ok then error(err, 0) end
    return w
end

return M
