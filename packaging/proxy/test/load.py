#!/usr/bin/env python3
# Open-loop load: RATE new requests/s for DURATION s, each on a fresh connection, client timeout TIMEOUT s.
# usage: load.py URL DURATION RATE TIMEOUT [POST_EVERY]  -> per-request lines to stdout, summary to stderr
import http.client, sys, threading, time, urllib.parse
url, dur, rate, tmo = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
post_every = int(sys.argv[5]) if len(sys.argv) > 5 else 0
u = urllib.parse.urlsplit(url); t0 = time.time(); res = []; lock = threading.Lock()
def one(i):
    s = time.time(); method = "POST" if post_every and i % post_every == 0 else "GET"
    try:
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=tmo)
        c.request(method, u.path or "/", body=(f"{t0:.0f} req {i}" if method == "POST" else None))
        r = c.getresponse(); body = r.read().decode().strip(); out = f"{r.status} {body[:40]}"
        ok = r.status == 200
    except Exception as e:
        out, ok = f"ERR {type(e).__name__}: {str(e)[:60]}", False
    e = time.time()
    with lock: res.append((i, method, s - t0, e - s, ok, out))
ths = []; i = 0
while time.time() - t0 < dur:
    th = threading.Thread(target=one, args=(i,), daemon=True); th.start(); ths.append(th); i += 1
    time.sleep(max(0, t0 + i / rate - time.time()))
for th in ths: th.join(tmo + 5)
res.sort()
for r in res: print(f"{r[0]} {r[1]} t={r[2]:.2f} lat={r[3]:.3f} {'OK' if r[4] else 'FAIL'} {r[5]}")
ok = sum(r[4] for r in res); lat = sorted(r[3] for r in res if r[4])
from collections import Counter
fails = Counter(r[5].split(":")[0] if r[5].startswith("ERR") else r[5][:3] for r in res if not r[4])
fw = [r[2] for r in res if not r[4]]
print(f"SUMMARY sent={i} done={len(res)} ok={ok} failed={len(res)-ok} unfinished={i-len(res)} "
      f"max_lat={max(lat) if lat else 0:.2f}s p50={lat[len(lat)//2] if lat else 0:.3f}s "
      f"fail_kinds={dict(fails)} fail_window={'%.1f-%.1f' % (min(fw), max(fw)) if fw else '-'}s", file=sys.stderr)
