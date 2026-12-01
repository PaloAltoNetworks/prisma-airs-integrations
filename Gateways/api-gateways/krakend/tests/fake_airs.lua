-- Prisma AIRS answers for the tests, as the sync scan API returns them. An answer is {status, body}.
local M = {}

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
