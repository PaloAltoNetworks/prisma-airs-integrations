-- The Nano stand-in follows the documented LuaScript API (IBM API Connect 12.1.1, luascript_extension_functions.html).
local t = require('t')
local stub = require('nano_stub')
local fake = require('fake_airs')

local S = {}

function S.headers_are_case_insensitive()
    local ctx = stub.new({ request = { headers = { ['Content-Type'] = 'application/json' }, body = '{}' } })
    local req = ctx:get_message('request')
    t.eq(req.headers:get('content-type'), 'application/json')
    req.headers:set('Foo', 'x')
    t.eq(req.headers:get('foo'), 'x')
    t.eq(req.headers.FOO, 'x')
    t.eq(req.headers['foo'], 'x')
    req.headers.Bar = 'y'
    t.eq(req.headers:get('BAR'), 'y')
    req.headers:set('foo', nil)
    t.eq(req.headers:get('Foo'), nil)
end

function S.headers_can_be_replaced_with_a_table()
    local ctx = stub.new({})
    local m = ctx:create_message('m')
    m.headers = { ['X-One'] = '1' }
    t.eq(m.headers:get('x-one'), '1')
end

function S.messages()
    local ctx = stub.new({})
    t.eq(ctx:get_message('nothing'), nil)
    local a = ctx:create_message('m')
    local b = ctx:create_message('m')
    t.ok(a == b, 'create_message returns the existing message')
    a.status = 244
    t.eq(ctx:get_message('m').status, 244)
end

function S.variables()
    local ctx = stub.new({ vars = { k = 'v' } })
    t.eq(ctx:get('k'), 'v')
    ctx:set('n', { a = 1 })
    t.eq(ctx:get('n'), { a = 1 })
    t.eq(ctx:get('missing'), nil)
end

function S.body_read_as()
    local tbl = { messages = {} }
    local function read(as)
        local ctx = stub.new({ read_as = as, request = { body = '{"messages":[]}', table = tbl } })
        return ctx:get_message('request').body:read()
    end
    t.eq(read(nil), '{"messages":[]}')
    t.ok(read('table') == tbl)
    t.eq(read('buffer'):tostring(), '{"messages":[]}')
    t.eq(read('nil'), nil)
    t.raises(function() read('throw') end, 'not loaded')
end

function S.body_write()
    local ctx = stub.new({ request = { body = 'a' } })
    local req = ctx:get_message('request')
    req.body:write('b')
    t.eq(req.body:read(), 'b')
end

function S.run_action_dispatches_and_unknown_raises()
    local ctx, world = stub.new({})
    local ran = false
    world.actions['x'] = function(c) ran = (c == ctx) end
    ctx:run_action('x')
    t.ok(ran)
    t.raises(function() ctx:run_action('nope') end, 'nope')
end

function S.console_collects_lines()
    local _, world = stub.new({})
    console.info('a %s', 'b')
    console.warn('c', 'd')
    console.info('%s', 'abc%3D%3D')
    t.eq(world.console, { { 'info', 'a b' }, { 'warn', 'c d' }, { 'info', 'abc%3D%3D' } })
    t.raises(function() console.info('abc%3D%3D') end, 'invalid option')
end

function S.fake_airs_records_and_answers()
    local ctx, world = stub.new({})
    world.actions['prisma-airs-scan'] = fake.action(world, { status = 200, body = '{"action":"allow"}' })
    local m = ctx:create_message('prismaAirsScanRequest')
    m.headers:set('x-pan-token', 'k')
    m.body:write('{"contents":[]}')
    ctx:run_action('prisma-airs-scan')
    t.eq(#world.scans, 1)
    t.eq(world.scans[1].headers['x-pan-token'], 'k')
    t.eq(world.scans[1].body, '{"contents":[]}')
    local r = ctx:get_message('prismaAirsScanResponse')
    t.eq(r.status, 200)
    t.eq(r.body:read(), '{"action":"allow"}')
end

function S.fake_airs_failures()
    local ctx, world = stub.new({})
    world.actions['a'] = fake.action(world, { raise = 'TimeoutError' })
    world.actions['b'] = fake.action(world, { none = true })
    ctx:create_message('prismaAirsScanRequest')
    t.raises(function() ctx:run_action('a') end, 'TimeoutError')
    ctx:run_action('b')
    t.eq(ctx:get_message('prismaAirsScanResponse'), nil)
end

return S
