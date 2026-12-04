# Keep requests while a service is frozen

When nyren freezes a service, clients of that service wait and then fail: their connections sit in the kernel's accept queue until their own timeout, and if the verdict is kill or stop_unit, every waiting request is reset and new ones are refused until the fixed service is deployed. These templates put a reverse proxy in front of the service that holds requests while nyren has it frozen or down, and sends them on once it is thawed or the fixed service answers.

- `haproxy/`: HAProxy (stock Ubuntu `haproxy`, Lua built in): `haproxy.cfg` and `nyren-hold.lua`.
- `nginx/`: nginx with the stock Lua module (`libnginx-mod-http-lua`): `nyren-hold.conf`, `nyren_hold.lua`, and a systemd drop-in for the hook socket's root-only directory.
- `nyren-proxy-hook`: the script nyrend runs on each freeze and verdict, which tells the proxy to hold or release; `proxy-hold.conf` maps units to proxy objects.

## Setup

1. Install a proxy and copy its template, replacing `app`, `127.0.0.1:8081` and port 80 with your own:
   - HAProxy: `apt install haproxy socat`, then copy `haproxy/haproxy.cfg` and `haproxy/nyren-hold.lua` to `/etc/haproxy/`.
   - nginx: `apt install nginx libnginx-mod-http-lua curl`, then copy `nginx/nyren-hold.conf` to `/etc/nginx/conf.d/`, `nginx/nyren_hold.lua` to `/etc/nginx/lua/`, and `nginx/nyren-hold.service.conf` to `/etc/systemd/system/nginx.service.d/nyren-hold.conf`. Run `systemctl daemon-reload`.
2. Install the hook: `install -m 0700 -o root -g root nyren-proxy-hook /usr/local/sbin/`. Copy `proxy-hold.conf` to `/etc/nyren/` with one line per unit you proxy, for example `shop.service haproxy app/app1` or `shop.service nginx app`.
3. Turn the hook on in `/etc/nyren/profile.toml` with `incident_hook = "/usr/local/sbin/nyren-proxy-hook"`, then `systemctl restart nyrend`. It is off by default.
4. Restart the proxy, and send clients to the proxy instead of the service.

## How it works

nyrend runs `incident_hook` as `<path> <event> <unit> <incident>` after each successful freeze (`freeze`) and verdict (`thaw`, `kill`, `stop_unit`) on a systemd service. It runs one hook at a time, in order, for at most 10 seconds each, without holding up containment. It runs the file only if it is an absolute path to a regular file owned by root with no group or other permissions. The path comes only from the local profile, never from the control plane.

| Event | HAProxy (runtime API socket) | nginx (hold socket) | Requests |
|---|---|---|---|
| `freeze` | server `state maint` | upstream `frozen` | held in the proxy, not sent to the frozen service |
| `thaw` | `state ready`, `health up` | released | sent on at once |
| `kill`, `stop_unit` | `state ready`, `health down` | upstream `down` | held until the service answers again: the health check (HAProxy) or a TCP connect (nginx) sees the fixed service |

The hold is the proxy waiting before it picks a server: a Lua action that sleeps in 100 ms steps without blocking the proxy. In HAProxy it waits while the backend has no server in state `UP`, so any other outage is held the same way. Nothing else marks the service dead: HAProxy runs no health checks on a server in MAINT, and open source nginx has no active checks.

A request that reached the service just before the freeze waits for the thaw on its own connection: proxy timeouts are 150 s, longer than the hold. If the service is killed instead, that connection is reset. The proxy retries such a request after the fixed service answers only when its method is GET, HEAD or OPTIONS. Anything else (POST, PUT, PATCH, DELETE) may have reached the service and gets 503. Held requests never reached the frozen service, whatever their method, and are sent exactly once.

## Limits

| Limit | Default | Where | Past it |
|---|---|---|---|
| Longest hold | 120 s | HAProxy `lua-load` argument 1; nginx `max_wait` | 503, `Retry-After: 30` |
| Requests held at once | 1000 | HAProxy `lua-load` argument 2; nginx `max_held` (per worker) | 503, `Retry-After: 30` |
| Request body | 10 MB | HAProxy `http-request deny`; nginx `client_max_body_size` | 413 |

A held request costs one connection and at most one buffer: the proxy has not read its body yet, so the body waits in the client's TCP window. A freeze that outlasts the longest hold, such as one waiting for a person's verdict, ends in 503 for the waiting clients. Raise the hold to match how long your verdicts take. Clients with a shorter timeout of their own still give up first. If the service is thawed outside nyren, release it by hand with `nyren-proxy-hook thaw <unit> manual`.

## Measured

On a Boat sandbox (Ubuntu 24.04, 4 vCPU), a Python test service ran as a systemd unit, with a 1024 accept backlog. The load was 20 new connections a second for 40 s, every tenth a POST, with a 60 s client timeout. The service was frozen at t=5 s the way nyren's `contain` does it (`cgroup.freeze`); kill is `cgroup.kill` and stop_unit is that plus `systemctl stop`. The fixed service was started 10 s after the kill. The hook ran right after each step. The scripts are in `test/`: copy the directory to `/opt/proxy/test`, install `demo.service`, and run `HOOK=/usr/local/sbin/nyren-proxy-hook test/scenario.sh http://127.0.0.1:80/ kill 10 10 40 20 60 10` as root. The arguments are the URL, `thaw|kill|stop`, the freeze seconds, the seconds until the fix, the duration, the rate, the client timeout, and every n-th request as a POST.

| Path | Scenario | Sent | OK | Failed | Max latency | POSTs stored |
|---|---|---|---|---|---|---|
| Direct, no POSTs | freeze 20 s, thaw | 800 | 800 | 0 | 19.97 s | - |
| Direct, no POSTs | freeze 10 s, kill, fixed +10 s | 800 | 399 | 401 (200 reset at the kill, 201 refused) | - | - |
| Direct, no POSTs | freeze 10 s, stop_unit, fixed +10 s | 800 | 398 | 402 (200 reset, 202 refused) | - | - |
| HAProxy | freeze 20 s, thaw | 800 | 800 | 0 | 20.18 s | 80 of 80, once each |
| HAProxy | freeze 10 s, kill, fixed +10 s | 800 | 800 | 0 | 20.76 s | 80 of 80, once each |
| HAProxy | freeze 10 s, stop_unit, fixed +10 s | 800 | 800 | 0 | 20.77 s | 80 of 80, once each |
| nginx | freeze 20 s, thaw | 800 | 800 | 0 | 20.05 s | 80 of 80, once each |
| nginx | freeze 10 s, kill, fixed +10 s | 800 | 800 | 0 | 20.56 s | 80 of 80, once each |
| nginx | freeze 10 s, stop_unit, fixed +10 s | 800 | 800 | 0 | 20.56 s | 80 of 80, once each |

The proxy adds at most 0.2 s to a freeze and thaw, and at most 0.8 s to a kill and redeploy, on top of the time the service is frozen and down. A GET that was already inside the service when it was killed, sent through the proxy, was answered by the fixed service: after 14.1 s through HAProxy and 13.2 s through nginx. Without a proxy it was reset. With the limits lowered to a 5 s hold and 50 held requests, a 15 s freeze gave 503 with `Retry-After: 30` to the requests past either limit. Every POST that was answered was stored once.

Without a proxy, a freeze longer than the client's timeout fails every request that arrives in the first part of the freeze: 302 of 1100 failed with a 30 s client timeout and a 45 s freeze. The kernel itself never times out a connection waiting in the accept queue.

Envoy holds requests too (`max_pending_requests` with retries), but it is not packaged in Ubuntu 24.04. Caddy 2.6 (`lb_try_duration`) waits only for an available upstream, has no way to mark one unavailable on demand without a health-check endpoint, and has no cap on waiting requests. nginx without Lua cannot wait: its upstream `queue` and active health checks are NGINX Plus only, and njs gained `setTimeout` in `js_access` in 0.9.9, while Ubuntu ships 0.8.2. systemd socket activation keeps the listening socket across a restart, so a killed and restarted service still gets the connections waiting in the backlog. Connections the dead service had accepted are still lost, and it cannot hold requests away from a frozen service.

Vendor documentation: HAProxy [`timeout queue`](https://docs.haproxy.org/2.8/configuration.html#4-timeout%20queue), [`retry-on`](https://docs.haproxy.org/2.8/configuration.html#4-retry-on), [`tune.lua.session-timeout`](https://docs.haproxy.org/2.8/configuration.html#3.2-tune.lua.session-timeout), [`set server`](https://docs.haproxy.org/2.8/management.html#9.3-set%20server), [`core.msleep`](https://www.arpalert.org/src/haproxy-lua-api/2.8/index.html#core.msleep); nginx [`proxy_next_upstream`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream), [upstream `server`](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#server) and [`queue`](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#queue), [`js_access`](https://nginx.org/en/docs/http/ngx_http_js_module.html#js_access), lua-nginx-module [`ngx.sleep`](https://github.com/openresty/lua-nginx-module#ngxsleep); Envoy [circuit breaking](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/upstream/circuit_breaking); Caddy [`reverse_proxy`](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#load-balancing); systemd [`sd_listen_fds`](https://www.freedesktop.org/software/systemd/man/latest/sd_listen_fds.html) and [`systemd.socket`](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html#FlushPending=).
