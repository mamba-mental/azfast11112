#!/usr/bin/env python3
"""Probe + auth + scan MongoDB Atlas shards from a GHA runner egress."""
import json, socket, ssl, sys, time, traceback

SHARDS = {
 "cluster0-shard-00-00.0h7jj.mongodb.net": "34.82.80.92",
 "cluster0-shard-00-01.0h7jj.mongodb.net": "34.127.16.141",
 "cluster0-shard-00-02.0h7jj.mongodb.net": "34.168.142.61",
 "ksiegoboty-shard-00-00.0h7jj.mongodb.net": "74.248.234.76",
 "ksiegoboty-shard-00-01.0h7jj.mongodb.net": "20.215.234.121",
 "ksiegoboty-shard-00-02.0h7jj.mongodb.net": "134.112.57.197",
}
CREDS = [
 ("ksiegobotydbadmin", "pkY65HMFUocWgVGo"),
 ("agentdbadmin", "Mr7e3CUGDrH3KfyU"),
 ("ksiegoboty-management", "U3c0p0SWScawaEQt"),
 ("agentdbreader", "fesxBLYDuNy8ORNP"),
]
out = {"probes": [], "auth": [], "scan": {}}

# ---------- phase 1: network probes ----------
for host, ip in SHARDS.items():
    for target in (ip, host):
        t0 = time.time()
        rec = {"target": target, "host": host}
        try:
            s = socket.create_connection((target, 27017), timeout=10)
            rec["tcp"] = "open"
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                t = ctx.wrap_socket(s, server_hostname=host)
                rec["tls"] = t.version()
                t.close()
            except Exception as e:
                rec["tls"] = f"ERR {type(e).__name__} {str(e)[:80]}"
                try: s.close()
                except Exception: pass
        except Exception as e:
            rec["tcp"] = f"{type(e).__name__} {str(e)[:60]}"
        rec["secs"] = round(time.time() - t0, 1)
        print(json.dumps(rec), flush=True)
        out["probes"].append(rec)

open("probe.json", "w").write(json.dumps(out, indent=1))

if not any(p.get("tls") and not str(p["tls"]).startswith("ERR") for p in out["probes"]):
    print("NO REACHABLE SHARD WITH TLS -> stop", flush=True)
    sys.exit(0)

# ---------- phase 2: auth ----------
try:
    import pymongo
    print("pymongo", pymongo.version, flush=True)
except Exception:
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "pymongo"])
    import pymongo
    print("pymongo installed", pymongo.version, flush=True)

good = []
for host, ip in SHARDS.items():
    for user, pw in CREDS:
        uri = (f"mongodb://{user}:{pw}@{ip}:27017/admin?directConnection=true&tls=true"
               f"&tlsAllowInvalidCertificates=true&authSource=admin&serverSelectionTimeoutMS=12000"
               f"&connectTimeoutMS=12000&socketTimeoutMS=60000")
        t0 = time.time()
        rec = {"host": host, "ip": ip, "user": user}
        try:
            c = pymongo.MongoClient(uri, appname="gh-probe")
            c.admin.command("ping")
            rec["ok"] = True
            rec["dbs"] = c.list_database_names()
            good.append((host, ip, user, pw, c))
            print(json.dumps(rec), flush=True)
        except Exception as e:
            rec["ok"] = False
            rec["err"] = f"{type(e).__name__}: {str(e)[:160]}"
            print(json.dumps(rec), flush=True)
        rec["secs"] = round(time.time() - t0, 1)
        out["auth"].append(rec)
        if rec.get("ok"):
            break
open("auth.json", "w").write(json.dumps(out, indent=1))
print("AUTH OK count:", len(good), flush=True)
if not good:
    sys.exit(0)
