-- Settings: names and rules; a value that can't be read refuses every call, naming the setting, never its value.
local t = require('t')
local core = require('core')

local S = {}
local function cfg(raw)
    local base = { currentProfile = 'test-profile' }
    for k, v in pairs(raw or {}) do base[k] = v end
    return core.settings(base)
end

function S.defaults()
    local c = cfg()
    t.eq(c.ok, true)
    t.eq(c.problem, nil)
    t.eq(c.mode, 'enforce')
    t.eq(c.failOpen, false)
    t.eq(c.onScanError, 'block')
    t.eq(c.scanRoles, { 'user' })
    t.eq(c.maxScanChars, 100000)
    t.eq(c.truncFailClosed, true)
    t.eq(c.applyMask, false)
    t.eq(c.allowDocRefs, false)
    t.eq(c.blockMode, 'native')
    t.eq(c.appName, 'Gateway')
    t.eq(c.agentId, '')
    t.eq(c.agentVersion, '')
    t.eq(c.endpoint, 'service.api.aisecurity.paloaltonetworks.com')
    t.eq(c.scanUrl, 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request')
    t.eq(c.profile, 'test-profile')
end

function S.values_are_read_as_text_trimmed_and_in_any_letter_case()
    local c = cfg({ enforcementMode = ' Monitor ', failOpen = 'TRUE', onScanError = 'Allow', scanMessageRoles = 'system, assistant,developer,user,tool',
                    maxScanChars = '50', truncationFailClosed = false, applyDlpMasking = true, allowDocumentReferences = 'TRUE',
                    blockStatus = '403', appName = 'Billing API 2',
                    agentId = 'agent-7', agentVersion = string.rep('v', 120), prismaAirsEndpoint = 'SERVICE-DE.api.aisecurity.paloaltonetworks.com' })
    t.eq(c.ok, true, c.message)
    t.eq(c.mode, 'monitor')
    t.eq(c.failOpen, true)
    t.eq(c.onScanError, 'allow')
    t.eq(c.scanRoles, { 'user', 'system', 'assistant' })
    t.eq(c.maxScanChars, 50)
    t.eq(c.truncFailClosed, false)
    t.eq(c.applyMask, true)
    t.eq(c.allowDocRefs, true)
    t.eq(c.blockMode, '403')
    t.eq(c.appName, 'Billing API 2')
    t.eq(c.agentId, 'agent-7')
    t.eq(#c.agentVersion, 100)
    t.eq(c.scanUrl, 'https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request')
    t.eq(cfg({ maxScanChars = 2097152 }).maxScanChars, 2097152)
    t.eq(cfg({ blockStatus = 'native' }).blockMode, 'native')
    t.eq(cfg({ failOpen = '' }).failOpen, false, 'blank is the default')
end

function S.bad_values_refuse_naming_only_the_setting()
    local bad = {
        enforcementMode = 'audit-x7', failOpen = 'yes-x7', onScanError = 'ignore-x7', scanMessageRoles = 'user,robot-x7', maxScanChars = '0',
        truncationFailClosed = '1', applyDlpMasking = 'on-x7', allowDocumentReferences = 'yes-x7', blockStatus = '600', appName = 'bad/name-x7', prismaAirsEndpoint = 'evil.example.com',
    }
    for name, value in pairs(bad) do
        local c = cfg({ [name] = value })
        t.eq(c.ok, false, name)
        t.eq(c.problem, name)
        t.eq(c.message, 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: ' .. name .. '.')
        t.hasnt(c.message, tostring(value), name)
    end
    t.eq(cfg({ maxScanChars = '2097153' }).problem, 'maxScanChars')
    t.eq(cfg({ maxScanChars = '1e3' }).problem, 'maxScanChars')
    t.eq(cfg({ scanMessageRoles = 'user,,system' }).problem, 'scanMessageRoles')
    t.eq(cfg({ appName = string.rep('a', 65) }).problem, 'appName')
    t.eq(cfg({ prismaAirsEndpoint = 'service-d.api.aisecurity.paloaltonetworks.com' }).problem, 'prismaAirsEndpoint')
    t.eq(cfg({ prismaAirsEndpoint = 'service.api.aisecurity.paloaltonetworks.com.evil.com' }).problem, 'prismaAirsEndpoint')
end

function S.profile_required()
    local c = core.settings({})
    t.eq(c.ok, false)
    t.eq(c.problem, 'currentProfile')
    t.eq(core.settings({ currentProfile = '  ' }).problem, 'currentProfile')
end

function S.first_problem_is_named()
    t.eq(cfg({ failOpen = 'x', appName = '/' }).problem, 'failOpen')
end

-- A misspelled name would leave its setting at the default while the operator takes it as set. A name that starts with _ is a
-- comment; one that is no plain word is not repeated.
function S.a_name_that_is_no_setting_refuses_every_call()
    t.eq(cfg({ scanMessageRole = 'system' }).problem, 'scanMessageRole (no setting has this name)')
    t.eq(cfg({ scanMessageRole = 'system' }).message, core.config_message('scanMessageRole (no setting has this name)'))
    t.eq(cfg({ failopen = 'true' }).problem, 'failopen (no setting has this name)')
    for _, k in ipairs({ 'a name with spaces', '4111111111111111', 7 }) do t.eq(cfg({ [k] = 'x' }).problem, k == 7 and '7 (no setting has this name)' or 'a name (no setting has this name)', tostring(k)) end
    t.eq(cfg({ _note = 'x', ['_a b'] = {} }).ok, true)
end

function S.not_a_table()
    local c = core.settings('profile=x')
    t.eq(c.ok, false)
    t.eq(c.problem, 'the settings')
end

-- Prisma AIRS's API hosts: service (US), service-<two letters> for a region, and service-frmod (FedRAMP Moderate).
function S.the_fedramp_moderate_host_is_accepted()
    local c = cfg({ prismaAirsEndpoint = 'Service-FRMOD.api.aisecurity.paloaltonetworks.com' })
    t.eq(c.ok, true, c.message)
    t.eq(c.scanUrl, 'https://service-frmod.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request')
    for _, h in ipairs({ 'service-frmo', 'service-frmodx', 'service-xfrmod', 'service-frhigh', 'service--frmod', 'xservice-frmod', 'service-fr-mod' }) do
        t.eq(cfg({ prismaAirsEndpoint = h .. '.api.aisecurity.paloaltonetworks.com' }).problem, 'prismaAirsEndpoint', h)
    end
    t.eq(cfg({ prismaAirsEndpoint = 'service-frmod.api.aisecurity.paloaltonetworks.com.evil.com' }).problem, 'prismaAirsEndpoint')
end

function S.the_agent_version_is_cut_to_100_utf8_bytes_where_a_character_ends()
    t.eq(cfg({ agentVersion = string.rep('\195\169', 60) }).agentVersion, string.rep('\195\169', 50))
    t.eq(cfg({ agentVersion = string.rep('\228\184\173', 40) }).agentVersion, string.rep('\228\184\173', 33), '99 bytes: the 34th character would end past 100')
end

-- A list or an object is never a setting's value.
function S.a_list_or_an_object_is_a_bad_value_for_every_setting()
    for _, name in ipairs({ 'currentProfile', 'enforcementMode', 'failOpen', 'onScanError', 'scanMessageRoles', 'maxScanChars', 'truncationFailClosed',
                            'applyDlpMasking', 'allowDocumentReferences', 'blockStatus', 'appName', 'agentId', 'agentVersion', 'prismaAirsEndpoint' }) do
        for _, v in ipairs({ { 'a', 'b' }, { a = 'b' }, {} }) do t.eq(cfg({ [name] = v }).problem, name, name) end
    end
end

return S
