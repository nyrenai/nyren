-- nyren hold for nginx (lua-nginx-module): holds a request while nyren's incident hook says
-- its upstream is frozen or down, then lets it through; retries a safe request whose upstream
-- connection was reset by a kill once the fixed service answers.
--
-- State per upstream in lua_shared_dict nyren_hold: "frozen" (wait), "down" (wait until a TCP
-- connect to the upstream succeeds), absent (pass). The hook sets it through the root-only
-- admin socket in nyren-hold.conf.

local M = {
    max_wait = 120,    -- seconds a request is held at most
    max_held = 1000,   -- requests held at once, per worker process
    retry_after = 30,  -- Retry-After on the 503 past a limit
    step = 0.1,        -- poll interval, seconds
    -- Replayed after a reset: safe methods only. PUT and DELETE are idempotent by RFC 9110
    -- but often not in practice; add them only if your service makes them so.
    retry_methods = { GET = true, HEAD = true, OPTIONS = true },
}

local dict = ngx.shared.nyren_hold
local held = 0

local function reachable(host, port)
    local sock = ngx.socket.tcp()
    sock:settimeout(500)
    local ok = sock:connect(host, port)
    sock:close()
    return ok
end

-- True while the upstream is held. One request per upstream probes a "down" one at a time.
local function holding(name, host, port)
    local state = dict:get(name)
    if state == "down" and dict:add(name .. ":probe", true, 0.5) and reachable(host, port) then
        dict:delete(name)
        return false
    end
    return state ~= nil
end

local function busy()
    ngx.header["Retry-After"] = M.retry_after
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end

-- Waits while `cond()`; false if still true after max_wait or too many are held.
local function wait(cond)
    if not cond() then
        return true
    end
    if held >= M.max_held then
        return false
    end
    held = held + 1
    local deadline = ngx.now() + M.max_wait
    while cond() and ngx.now() < deadline do
        ngx.sleep(M.step)
    end
    held = held - 1
    return not cond()
end

-- access_by_lua: hold while the upstream is frozen or down.
function M.access(name, host, port)
    if not wait(function() return holding(name, host, port) end) then
        return busy()
    end
end

-- error_page 502 504 = @nyren_retry: the upstream failed this request (reset by a kill,
-- refused). Safe methods wait for the service to answer again and go once more; anything
-- else gets 503, as it may have reached the service.
function M.retry(name, host, port, again)
    if not M.retry_methods[ngx.req.get_method()] then
        return busy()
    end
    if not wait(function() return holding(name, host, port) or not reachable(host, port) end) then
        return busy()
    end
    return ngx.exec(again)
end

-- The admin socket: /hold?upstream=<name>&state=frozen|down|release
function M.admin()
    local args = ngx.req.get_uri_args()
    local name, state = args.upstream, args.state
    if type(name) ~= "string" or name == "" then
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end
    if state == "release" then
        dict:delete(name)
    elseif state == "frozen" or state == "down" then
        dict:set(name, state)
    else
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end
    ngx.say(name, " ", state)
end

return M
