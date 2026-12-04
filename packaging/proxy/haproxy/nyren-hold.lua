-- nyren hold: an http-request action that holds a request while its backend has no usable
-- server, instead of answering 503 at once. nyren's incident hook puts the server in MAINT on
-- freeze and back to READY on thaw; after a kill it marks the server DOWN and the health check
-- brings it UP when the fixed service answers. Any other outage is held the same way.
--
-- haproxy.cfg:  lua-load /etc/haproxy/nyren-hold.lua <max_wait_s> <max_held>
--               http-request lua.nyren_hold <backend>
-- Sets txn.nyren_hold to "full" (too many held) or "timeout" (still down after max_wait_s);
-- the config answers those with 503 and Retry-After.

local args = table.pack(...)
local max_wait_ms = (tonumber(args[1]) or 120) * 1000
local max_held = tonumber(args[2]) or 1000
local step_ms = 100

-- Held requests by deadline: a stream aborted mid-sleep never runs its cleanup, so a slot
-- frees itself at its deadline instead of leaking.
local held = {}
local next_id = 0

local function count_held(now)
    local n = 0
    for id, deadline in pairs(held) do
        if deadline <= now then held[id] = nil else n = n + 1 end
    end
    return n
end

local function usable(be)
    for _, srv in pairs(be.servers) do
        -- Exactly "UP": "UP 1/2" is a server whose checks started failing.
        if srv:get_stats().status == "UP" then
            return true
        end
    end
    return false
end

local function now_ms()
    local t = core.now()
    return t.sec * 1000 + t.usec // 1000
end

core.register_action("nyren_hold", { "http-req" }, function(txn, backend)
    local be = core.backends[backend]
    if be == nil or usable(be) then
        return
    end
    local start = now_ms()
    if count_held(start) >= max_held then
        txn:set_var("txn.nyren_hold", "full")
        return
    end
    next_id = next_id + 1
    local id = next_id
    held[id] = start + max_wait_ms + 1000
    while not usable(be) do
        if now_ms() - start >= max_wait_ms then
            held[id] = nil
            txn:set_var("txn.nyren_hold", "timeout")
            return
        end
        core.msleep(step_ms)
    end
    held[id] = nil
    txn:set_var("txn.nyren_held_ms", now_ms() - start)
end, 1)
