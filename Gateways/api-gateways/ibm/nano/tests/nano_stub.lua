-- A stand-in for the DataPower Nano Gateway's LuaScript API, as IBM documents it (API Connect 12.1.1,
-- luascript_extension_functions.html): context (get, set, get_message, create_message, run_action), messages (status,
-- status_text, headers, body), and the console. Behaviour IBM does not document is a choice made here and named in the
-- options, so a test can try each possibility: what body:read() hands back (read_as), and what an action does.
local M = {}

local function lower(k) return type(k) == 'string' and k:lower() or k end

-- Headers: names are case-insensitive (Nano lowercases them); get/set, table syntax, set(name, nil) deletes, and a list
-- value is several values.
local function headers(initial)
    local store = {}
    local h = {}
    function h:get(name) return store[lower(name)] end
    function h:set(name, value) store[lower(name)] = value end
    function h:all()
        local copy = {}
        for k, v in pairs(store) do copy[k] = v end
        return copy
    end
    setmetatable(h, {
        __index = function(_, k) return store[lower(k)] end,
        __newindex = function(_, k, v) store[lower(k)] = v end,
    })
    for k, v in pairs(initial or {}) do store[lower(k)] = v end
    return h
end
M.headers = headers

-- A body: read() returns what the message holds, in the form opts.read_as names: 'string' (the default), 'table' (the
-- parsed form the test supplies), 'buffer' (an object with tostring and len), 'nil', or 'throw' (IBM: read() "Throws
-- an error if the message is not loaded or parsed").
local function body(msg, text, tbl, read_as)
    local b = { text = text, table = tbl, read_as = read_as or 'string', written = nil }
    function b:read()
        if self.written ~= nil then return self.written end          -- what a step wrote is loaded
        if self.read_as == 'throw' then error('the message is not loaded or parsed', 2) end
        if self.read_as == 'nil' then return nil end
        if self.read_as == 'table' then return self.table end
        if self.read_as == 'buffer' then
            local s = self.text or ''
            return { tostring = function() return s end, len = function() return #s end }
        end
        return self.text
    end
    function b:write(v)
        self.written = v
        self.writes = (self.writes or 0) + 1
    end
    return b
end

local function message(name, spec, read_as)
    spec = spec or {}
    local fields = { status = spec.status, status_text = spec.status_text }
    local msg = {}
    fields.headers = headers(spec.headers)
    fields.body = body(msg, spec.body, spec.table, spec.read_as or read_as)
    setmetatable(msg, {
        __index = function(_, k) return fields[k] end,
        __newindex = function(_, k, v)
            if k == 'headers' then
                fields.headers = getmetatable(v) and v or headers(v)
            elseif k == 'status_text' then
                error('status_text is read-only', 2)
            else
                fields[k] = v
            end
        end,
    })
    msg.name = name
    return msg
end
M.message = message

-- new(opts) -> ctx, world. opts: request = {headers, body, table, status, read_as}, response = {...}, vars = {...},
-- read_as (for every message), actions = {name = fn(ctx)}. Installs a global console that collects lines in world.console.
function M.new(opts)
    opts = opts or {}
    local world = { messages = {}, vars = {}, actions = {}, console = {}, scans = {}, read_as = opts.read_as }
    for k, v in pairs(opts.vars or {}) do world.vars[k] = v end
    for k, v in pairs(opts.actions or {}) do world.actions[k] = v end
    if opts.request then world.messages.request = message('request', opts.request, opts.read_as) end
    if opts.response then world.messages.response = message('response', opts.response, opts.read_as) end

    local ctx = {}
    function ctx:get(name) return world.vars[name] end
    function ctx:set(name, value) world.vars[name] = value end
    function ctx:get_message(name) return world.messages[name] end
    function ctx:create_message(name)
        if not world.messages[name] then world.messages[name] = message(name, {}, world.read_as) end
        return world.messages[name]
    end
    function ctx:run_action(name)
        local a = world.actions[name]
        if not a then error('no action named ' .. tostring(name), 2) end
        return a(self)
    end

    -- IBM: each takes (format, ...args); string.format is used if the format has specifiers, otherwise the arguments are
    -- joined with spaces. Any '%' counts as a specifier here, with or without more arguments, as the strictest reading.
    local function log(level)
        return function(fmt, ...)
            local line
            local n = select('#', ...)
            if type(fmt) == 'string' and fmt:find('%%') then
                line = string.format(fmt, ...)
            else
                local parts = { tostring(fmt) }
                for i = 1, n do parts[#parts + 1] = tostring((select(i, ...))) end
                line = table.concat(parts, ' ')
            end
            world.console[#world.console + 1] = { level, line }
        end
    end
    console = { error = log('error'), warn = log('warn'), info = log('info'), debug = log('debug'), trace = log('trace') }
    return ctx, world
end

return M
