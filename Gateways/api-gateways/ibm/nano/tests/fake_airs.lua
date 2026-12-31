-- A stand-in for the Prisma AIRS Invoke: the action records the message the step built (its headers and body) and
-- writes the answer into the output message, as an Invoke with inputMessage/outputMessage would. The answer is a table
-- {status, body, headers}, {raise = 'text'} (the action fails), {none = true} (no output message), or a function of the
-- recorded request that returns one of these.
local stub = require('nano_stub')
local M = {}

M.IN, M.OUT = 'prismaAirsScanRequest', 'prismaAirsScanResponse'

function M.action(world, answer, names)
    names = names or {}
    local input, output = names.input or M.IN, names.output or M.OUT
    return function(ctx)
        local m = ctx:get_message(input)
        local rec = { headers = m and m.headers:all() or {}, body = m and m.body:read() or nil }
        world.scans[#world.scans + 1] = rec
        local a = type(answer) == 'function' and answer(rec) or answer
        if a.raise then error(a.raise, 0) end
        if a.none then return end
        local out = ctx:create_message(output)
        out.status = a.status
        out.headers = stub.headers(a.headers or { ['content-type'] = 'application/json' })
        out.body:write(a.body)
    end
end

-- Prisma AIRS answers, as the sync scan API returns them.
function M.allow(extra)
    local s = '{"action":"allow","category":"benign","scan_id":"s1","report_id":"r1","profile_name":"p"' .. (extra or '') .. '}'
    return { status = 200, body = s }
end
function M.block(side, dets, extra)
    side = side or 'prompt'
    local d = {}
    for _, k in ipairs(dets or { 'dlp' }) do d[#d + 1] = '"' .. k .. '":true' end
    local s = '{"action":"block","category":"malicious","scan_id":"s1","report_id":"r1","' .. side .. '_detected":{' ..
              table.concat(d, ',') .. '}' .. (extra or '') .. '}'
    return { status = 200, body = s }
end

return M
