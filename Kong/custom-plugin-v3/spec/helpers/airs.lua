-- A stand-in that answers like Prisma AIRS with a profile that blocks prompt
-- injections and sensitive data, and masks the latter: a card number is BLOCKED,
-- and the masked copy comes together with the block (measured on the live service in
-- December 2026; "allow" with a masked copy was never seen). BLOCKME stands for an
-- attack.
--
--   airs = Airs.live()           every scan gets the answer its text deserves
--   airs = Airs.live(function(answer, payload) ... end)    and a chance to change it

local M = {}

M.CARD = "4111 1111 1111 1111"
M.MASK = string.rep("X", 19)

local FLAGS = { "agent", "db_security", "dlp", "injection", "malicious_code", "toxic_content", "url_cats" }

local function flags(attack, number)
  local out = {}
  for _, f in ipairs(FLAGS) do out[f] = false end
  out.injection, out.dlp = attack, number
  return out
end

-- Positions count from 0, the last character belongs to the place, and a character
-- outside of the basic plane counts twice, as in JavaScript.
local function utf16(s)
  local n = 0
  for i = 1, #s do
    local b = s:byte(i)
    if b < 128 or b >= 192 then n = n + (b >= 240 and 2 or 1) end
  end
  return n
end

local function masked(s)
  local out, at, places = {}, 1, {}
  while true do
    local from, to = s:find("%d%d%d%d[ -]?%d%d%d%d[ -]?%d%d%d%d[ -]?%d%d%d%d", at)
    if not from then break end
    local before, after = s:sub(from - 1, from - 1), s:sub(to + 1, to + 1)
    if from > 1 and before:find("[%w_]") or after:find("[%w_]") then
      out[#out + 1] = s:sub(at, from); at = from + 1
    else
      out[#out + 1] = s:sub(at, from - 1) .. string.rep("X", to - from + 1)
      places[#places + 1] = { utf16(s:sub(1, from - 1)), utf16(s:sub(1, to)) - 1 }
      at = to + 1
    end
  end
  if #places == 0 then return nil end
  out[#out + 1] = s:sub(at)
  return { data = table.concat(out),
           pattern_detections = { { pattern = "Credit Card Number", locations = places } } }
end

function M.answer(payload)
  local c = payload.contents[1]
  local out = { action = "allow", category = "benign", error = false, timeout = false,
                scan_id = "scan-live", report_id = "R-live" }
  local stop = false
  for _, side in ipairs({ "prompt", "response" }) do
    if c[side] then
      local copy, attack = masked(c[side]), c[side]:find("BLOCKME", 1, true) ~= nil
      out[side .. "_detected"] = flags(attack, copy ~= nil)
      out[side .. "_masked_data"] = copy
      stop = stop or attack or copy ~= nil
    end
  end
  if c.tool_event then
    local tool = { metadata = c.tool_event.metadata }
    local any_attack, any_number = false, false
    for _, side in ipairs({ "input", "output" }) do
      local s = c.tool_event[side]
      if s and s ~= "" then
        local copy, attack = masked(s), s:find("BLOCKME", 1, true) ~= nil
        tool[side .. "_detected"] = { detection_entries = { { detections = flags(attack, copy ~= nil), masked_data = copy } } }
        any_attack, any_number = any_attack or attack, any_number or copy ~= nil
      end
    end
    tool.summary = { detections = flags(any_attack, any_number) }
    out.tool_detected = tool
    stop = stop or any_attack or any_number
  end
  if stop then out.action, out.category = "block", "malicious" end
  return out
end

function M.live(change)
  return setmetatable({}, { __index = function()
    return function(payload)
      local a = M.answer(payload)
      return change and change(a, payload) or a
    end
  end })
end

return M
