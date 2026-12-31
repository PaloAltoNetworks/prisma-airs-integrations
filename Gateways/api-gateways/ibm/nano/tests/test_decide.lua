-- The verdict, the decision, masking, refusals and the log line.
local t = require('t')
local core = require('core')
local fake = require('fake_airs')
local json = core.json

local S = {}
local CARD = '4111 1111 1111 1111'
local function cfg(raw)
    local base = { currentProfile = 'test-profile' }
    for k, v in pairs(raw or {}) do base[k] = v end
    return core.settings(base)
end
local function H() return function() return nil end end
local function req(text, extra, c)
    local b = { model = 'gpt-test', messages = json.array({ { role = 'user', content = text } }) }
    for k, v in pairs(extra or {}) do b[k] = v end
    return core.read_request(json.encode(b), H(), c or cfg())
end
local function answer(a) return core.judge(a.status, a.body) end
local function content(d) return (json.decode(d.refusal.body)).choices[1].message.content end

function S.judge_verdicts_and_failures()
    t.eq(core.judge(200, '{"action":"allow"}').outcome, 'allow')
    t.eq(core.judge(200, '{"action":"block"}').outcome, 'block')
    for _, a in ipairs({ { nil, '' }, { 500, '' }, { 502, '<html>' }, { 429, '{}' }, { 200, '' }, { 200, '[]' }, { 200, '{"category":"benign"}' },
                         { 200, '{"action":"maybe"}' }, { 200, '{"action":"allow","error":true}' }, { 200, '{"action":"allow","timeout":true}' },
                         { 200, '{"action":"allow","category":"timeout"}' }, { 302, '' }, { 0, '' }, { 'x', '' } }) do
        t.eq(core.judge(a[1], a[2]).outcome, 'failure', tostring(a[1]) .. ' ' .. a[2])
    end
    t.eq(core.judge(200, '{"action":"block","error":true}').outcome, 'block')
    t.eq(core.judge(200, { action = 'allow' }).outcome, 'allow', 'an answer Nano parsed itself')
end

function S.judge_refused_and_config()
    t.eq(core.judge(400, '{"error":"bad"}').outcome, 'refused')
    t.eq(core.judge(413, '').outcome, 'refused')
    t.eq(core.judge(401, '').outcome, 'config')
    t.eq(core.judge(403, '{"error":{"message":"Invalid API Key"}}').outcome, 'config')
    for _, b in ipairs({ '{"error":{"message":"AI Profile not found"}}', 'No default AI profile available', '{"message":"Profile X not found"}' }) do
        local j = core.judge(400, b)
        t.eq(j.outcome, 'config', b)
        t.eq(j.message, core.config_message('currentProfile'))
    end
end

function S.allow_passes()
    local p = req('hello')
    local d = core.decide(p, answer(fake.allow()), cfg())
    t.eq(d.action, 'pass')
    t.eq(d.outcome, 'allow')
    t.eq(d.carry.promptVerdict, 'allow')
    t.eq(d.carry.promptContext, 'hello')
    t.eq(d.carry.answered, false)
end

function S.block_is_a_chat_completion_naming_what_was_found()
    local p = req('card ' .. CARD)
    local d = core.decide(p, answer(fake.block('prompt', { 'dlp', 'injection' })), cfg())
    t.eq(d.action, 'refuse')
    t.eq(d.kind, 'block')
    t.eq(d.refusal.status, 200)
    t.eq(d.refusal.headers['x-airs-blocked'], 'true')
    t.eq(d.refusal.headers['x-airs-kind'], 'block')
    t.eq(d.refusal.headers['x-airs-scan-id'], 's1')
    t.eq(d.refusal.headers['x-airs-category'], 'malicious')
    t.eq(d.refusal.headers['Content-Type'], 'application/json')
    local b = json.decode(d.refusal.body)
    t.eq(b.object, 'chat.completion')
    t.eq(b.id, 'chatcmpl-prisma-airs')
    t.eq(b.model, 'gpt-test')
    t.eq(b.choices[1].finish_reason, 'stop')
    t.eq(content(d), 'Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected; ' ..
                     'Prompt injection or jailbreak attempt detected. Scan ID: s1.')
    t.eq(d.carry.answered, true)
    t.hasnt(d.refusal.body, CARD)
end

function S.stream_request_gets_a_refusal_stream()
    local p = req('card ' .. CARD, { stream = true })
    local d = core.decide(p, answer(fake.block()), cfg({ blockStatus = '403' }))
    t.eq(d.refusal.status, 200, 'a stream is always 200')
    t.eq(d.refusal.headers['Content-Type'], 'text/event-stream')
    local events = {}
    for data in d.refusal.body:gmatch('data: ([^\n]*)\n\n') do events[#events + 1] = data end
    t.eq(#events, 3)
    t.eq(events[3], '[DONE]')
    local first = json.decode(events[1])
    t.eq(first.object, 'chat.completion.chunk')
    t.eq(first.choices[1].delta.content, 'Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: s1.')
    t.ok(first.choices[1].finish_reason == json.null)
    local second = json.decode(events[2])
    t.ok(json.is_object(second.choices[1].delta))
    t.eq(second.choices[1].finish_reason, 'stop')
end

function S.block_status_setting()
    local d = core.decide(req('x'), answer(fake.block()), cfg({ blockStatus = '403' }))
    t.eq(d.refusal.status, 403)
end

function S.config_failure_and_refused()
    local d = core.decide(req('x'), core.judge(401, ''), cfg({ failOpen = true, onScanError = 'allow' }))
    t.eq(d.action, 'refuse')
    t.eq(d.kind, 'config')
    t.eq(content(d), 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.')
    local pr = core.decide(req('x'), core.judge(400, '{"error":{"message":"AI Profile not found"}}'), cfg({ onScanError = 'allow' }))
    t.eq(pr.action, 'refuse', 'no setting opens a profile Prisma AIRS cannot find')
    t.eq(content(pr), core.config_message('currentProfile'))
    local other = core.decide(req('x'), core.judge(400, '{"error":"x"}'), cfg({ onScanError = 'allow' }))
    t.eq(other.action, 'pass')
    t.eq(other.note, 'gap allowed: Prisma AIRS refused the content (HTTP 400)')
    local f = core.decide(req('x'), core.judge(nil, ''), cfg())
    t.eq(f.kind, 'failure')
    t.eq(content(f), 'Prisma AIRS could not scan this request, so it was not forwarded.')
    local fo = core.decide(req('x'), core.judge(503, ''), cfg({ failOpen = 'true' }))
    t.eq(fo.action, 'pass')
    t.eq(fo.carry.promptVerdict, 'failed-open')
    t.eq(fo.note, 'failed open: Prisma AIRS answered HTTP 503')
    local none = core.decide(req('x'), nil, cfg())
    t.eq(none.kind, 'failure')
    t.eq(none.note, 'a scan step did not run')
end

function S.monitor_mode_passes_and_names_what_it_would_have_done()
    local d = core.decide(req('card ' .. CARD), answer(fake.block()), cfg({ enforcementMode = 'monitor' }))
    t.eq(d.action, 'pass')
    t.eq(d.outcome, 'monitored_block')
    t.has(d.note, 'monitor mode, not enforced: Request blocked by Prisma AIRS security policy.')
    t.eq(core.decide(req('x'), core.judge(nil, ''), cfg({ enforcementMode = 'monitor' })).outcome, 'failed_open')
    local r = core.read_request('{"messages":"x"}', H(), cfg({ enforcementMode = 'monitor' }))
    t.eq(core.decide(r, nil, cfg({ enforcementMode = 'monitor' })).outcome, 'gap_unenforced')
    local m = core.decide(req('my card ' .. CARD), answer(fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}')),
                          cfg({ enforcementMode = 'monitor' }))
    t.eq(m.outcome, 'mask_not_applied')
    t.eq(m.action, 'pass')
end

function S.mask_rewrites_only_the_string_token()
    local raw = '{"model":"gpt-test","messages":[{"role":"system","content":"r\195\169gle"},{"role":"user","content":"my card ' .. CARD .. '"}]}'
    local p = core.read_request(raw, H(), cfg())
    local masked = 'my card XXXXXXXXXXXXXXXXXXX'
    local d = core.decide(p, answer(fake.allow(',"prompt_masked_data":{"data":"' .. masked .. '"}')), cfg())
    t.eq(d.action, 'mask')
    t.eq(d.masked, true)
    t.eq(d.body, (raw:gsub(CARD, 'XXXXXXXXXXXXXXXXXXX')), 'every other byte as it was, the system text included')
    t.eq(d.carry.promptContext, masked)
    t.eq(d.carry.promptVerdict, 'mask')
end

function S.mask_with_several_segments_and_multibyte_text()
    local raw = json.encode({ messages = json.array({ { role = 'user', content = 'caf\195\169 one' }, { role = 'user', content = 'two ' .. CARD } }) })
    local p = core.read_request(raw, H(), cfg())
    local d = core.decide(p, answer(fake.allow(',"prompt_masked_data":{"data":"caf\\u00e9 one\\ntwo XXXXXXXXXXXXXXXXXXX"}')), cfg())
    t.eq(d.action, 'mask')
    local b = json.decode(d.body)
    t.eq(b.messages[1].content, 'caf\195\169 one')
    t.eq(b.messages[2].content, 'two XXXXXXXXXXXXXXXXXXX')
end

function S.mask_that_cannot_be_written_back_is_a_block()
    local p = req('my card ' .. CARD)
    local d = core.decide(p, answer(fake.allow(',"prompt_masked_data":{"data":"my card XXXX"}')), cfg())
    t.eq(d.action, 'refuse')
    t.eq(d.outcome, 'block')
    t.eq(d.note, 'the masked text could not be written back exactly')
    local tbl = core.read_request({ messages = { { role = 'user', content = 'my card ' .. CARD } } }, H(), cfg())
    local d2 = core.decide(tbl, answer(fake.allow(',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}')), cfg())
    t.eq(d2.outcome, 'block', 'a body Nano parsed itself has no raw text to write back')
    local two = core.read_request(json.encode({ messages = json.array({ { role = 'user', content = 'a' }, { role = 'user', content = 'b' } }) }), H(), cfg())
    local d3 = core.decide(two, answer(fake.allow(',"prompt_masked_data":{"data":"a b"}')), cfg())
    t.eq(d3.outcome, 'block', 'the separator must stay a newline')
end

function S.apply_dlp_masking_turns_a_dlp_only_block_into_a_mask()
    local a = fake.block('prompt', { 'dlp' }, ',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}')
    t.eq(core.decide(req('my card ' .. CARD), answer(a), cfg()).outcome, 'block')
    t.eq(core.decide(req('my card ' .. CARD), answer(a), cfg({ applyDlpMasking = true })).outcome, 'mask')
    local b = fake.block('prompt', { 'dlp', 'injection' }, ',"prompt_masked_data":{"data":"my card XXXXXXXXXXXXXXXXXXX"}')
    t.eq(core.decide(req('my card ' .. CARD), answer(b), cfg({ applyDlpMasking = true })).outcome, 'block')
end

local function reply_plan(text, verdict, c)
    local carry = { v = 1, format = 'openai-chat', stream = 'none', model = 'gpt-test', bodyModel = 'gpt-test', promptContext = 'question',
                    promptVerdict = verdict or 'allow', txnId = '', sessionId = '', appUser = 'datapower-nano', agentId = '' }
    local body = json.encode({ choices = json.array({ { index = 0, message = { role = 'assistant', content = text }, finish_reason = 'stop' } }) })
    return core.read_reply(body, 200, H(), carry, c or cfg())
end

function S.reply_block_and_the_prompt_only_rule()
    local d = core.decide(reply_plan('here: ' .. CARD), answer(fake.block('response', { 'dlp' })), cfg())
    t.eq(d.action, 'refuse')
    t.eq(content(d), 'Response blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: s1.')
    t.eq(d.carry, nil)
    local po = core.decide(reply_plan('fine'), answer(fake.block('prompt', { 'dlp' })), cfg())
    t.eq(po.action, 'pass')
    t.eq(po.note, 'only the prompt context was flagged; the reply itself was clean')
    local fo = core.decide(reply_plan('fine', 'failed-open'), answer(fake.block('prompt', { 'dlp' })), cfg())
    t.eq(fo.action, 'refuse', 'a prompt that passed only by failOpen gets no such pass')
end

function S.reply_mask()
    local d = core.decide(reply_plan('here: ' .. CARD), answer(fake.allow(',"response_masked_data":{"data":"here: XXXXXXXXXXXXXXXXXXX"}')), cfg())
    t.eq(d.action, 'mask')
    t.eq(json.decode(d.body).choices[1].message.content, 'here: XXXXXXXXXXXXXXXXXXX')
end

function S.log_line_holds_no_content_key_or_profile()
    local outcomes = {
        core.decide(req('card ' .. CARD), answer(fake.block()), cfg()),
        core.decide(req('card ' .. CARD), answer(fake.allow()), cfg()),
        core.decide(req('card ' .. CARD), core.judge(401, ''), cfg()),
        core.decide(req('card ' .. CARD), core.judge(nil, ''), cfg({ failOpen = true })),
        core.decide(req('card ' .. CARD), answer(fake.block()), cfg({ enforcementMode = 'monitor' })),
    }
    for _, d in ipairs(outcomes) do
        local line = core.log_line(req('card ' .. CARD), d, 12)
        t.hasnt(line, CARD)
        t.hasnt(line, '4111')
        t.hasnt(line, 'test-profile')
        local l = json.decode(line)
        t.eq(l.v, 'panw-airs-nano1')
        t.eq(l.leg, 'request')
        t.eq(l.ms, 12)
    end
    local l = json.decode(core.log_line(req('x'), outcomes[1], 3))
    t.eq(l.outcome, 'block')
    t.eq(l.detections, 'prompt.dlp')
    t.eq(l.scan_id, 's1')
    t.eq(l.airs_status, '200')
end

function S.backstop()
    t.eq(core.BACKSTOP.status, 503)
    t.eq(core.BACKSTOP.headers['x-airs-kind'], 'failure')
    t.eq(json.decode(core.BACKSTOP.body).error.message, 'Prisma AIRS could not complete its check, so this was not passed on.')
end

-- Prisma AIRS answers HTTP 400 when one of the scan request's own fields is wrong (the first two bodies are its answers
-- of 11 December 2026 to an app_user and an ai_model over 100 bytes). The content was never judged, and the client chooses
-- some of those fields, so no setting lets the call pass: not onScanError=allow, which is for content Prisma AIRS refuses,
-- and not failOpen=true, which is for an outage.
local OWN_FIELDS = { '{"error":{"message":"\\"app user name too long\\"\\n"}}', '{"error":{"message":"\\"model name too long\\"\\n"}}',
                     '{"error":{"message":"app_name is too long"}}', '{"message":"Invalid transaction_id"}', 'SESSION ID too long', '{"error":"bad user_ip"}',
                     '{"error":"agent_version"}', '{"error":"ai_model"}', '{"error":"invalid metadata"}', '{"error":"Invalid request format"}' }

function S.a_400_about_the_scan_requests_own_fields_passes_under_no_setting()
    for _, b in ipairs(OWN_FIELDS) do
        for _, extra in ipairs({ {}, { onScanError = 'allow' }, { failOpen = 'true' }, { onScanError = 'allow', failOpen = 'true' } }) do
            local d = core.decide(req('x'), core.judge(400, b), cfg(extra))
            t.eq(d.action, 'refuse', b)
            t.eq(d.kind, 'failure', b)
            t.eq(d.note, "Prisma AIRS refused the scan request's own fields (HTTP 400)", b)
            t.eq(content(d), 'Prisma AIRS could not scan this request, so it was not forwarded.', b)
        end
    end
    local open = cfg({ onScanError = 'allow', failOpen = 'true' })
    local tbl = core.decide(req('x'), core.judge(400, { error = { message = 'app user name too long' } }), open)
    t.eq(tbl.action, 'refuse', 'an answer Nano parsed itself')
    local rd = core.decide(reply_plan('fine'), core.judge(400, OWN_FIELDS[1]), open)
    t.eq(rd.action, 'refuse', 'the reply leg too')
    t.eq(content(rd), 'Prisma AIRS could not scan this response, so it was withheld.')
end

function S.other_400s_keep_their_meaning()
    -- Prisma AIRS's answer of 10 November 2026 to a prompt over its limit: content it refused, which onScanError=allow passes.
    local long = '{"error":{"message":"\\"prompt length exceeds maximum allowed length of 2097152 characters\\"\\n"}}'
    t.eq(core.judge(400, long).outcome, 'refused')
    t.eq(core.decide(req('x'), core.judge(400, long), cfg({ onScanError = 'allow' })).action, 'pass')
    t.eq(core.decide(req('x'), core.judge(400, long), cfg({ failOpen = 'true' })).action, 'refuse')
    t.eq(core.judge(400, '').outcome, 'refused')
    t.eq(core.judge(413, 'metadata').outcome, 'refused', 'only a 400 is about the fields')
    -- The profile comes first, whatever else the text names.
    local j = core.judge(400, '{"error":{"message":"Invalid request format: AI Profile not found in metadata"}}')
    t.eq(j.outcome, 'config')
    t.eq(j.message, core.config_message('currentProfile'))
    -- An outage is still what failOpen passes.
    t.eq(core.decide(req('x'), core.judge(503, OWN_FIELDS[1]), cfg({ failOpen = 'true' })).action, 'pass')
end

function S.a_400_about_the_own_fields_is_logged_like_any_failure_and_never_quoted()
    local b = '{"error":{"message":"app user name too long: AIRSIBM-MARKER"}}'
    local mon = cfg({ enforcementMode = 'monitor' })
    local p = req('x', nil, mon)
    local d, other = core.decide(p, core.judge(400, b), mon), core.decide(p, core.judge(500, b), mon)
    t.eq({ d.action, d.outcome, d.kind }, { 'pass', 'failed_open', 'failure' })
    t.eq({ d.action, d.outcome, d.kind }, { other.action, other.outcome, other.kind }, 'as a 500 is logged')
    local line = core.log_line(p, d, nil)
    t.has(line, "Prisma AIRS refused the scan request's own fields (HTTP 400); monitor mode, not enforced: Prisma AIRS could not scan this request")
    t.eq(json.decode(line).airs_status, '400')
    t.hasnt(line, 'AIRSIBM-MARKER')
    local e = core.decide(req('x'), core.judge(400, b), cfg())
    t.hasnt(core.log_line(req('x'), e, nil), 'AIRSIBM-MARKER')
    t.hasnt(e.refusal.body, 'AIRSIBM-MARKER')
end

return S
