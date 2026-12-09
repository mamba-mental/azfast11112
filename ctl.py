#!/usr/bin/env python3
import json,socket,ssl,time,subprocess
out={}
def tcp(host,port,to=6):
    t0=time.time(); r={}
    try:
        s=socket.create_connection((host,port),timeout=to); r["tcp"]="open"; s.close()
    except Exception as e:
        r["tcp"]=f"{type(e).__name__}: {str(e)[:60]}"
    r["secs"]=round(time.time()-t0,2); return r
# egress
try:
    out["egress"]=subprocess.run(["curl","-s","-m","15","https://ipinfo.io/json"],capture_output=True,text=True).stdout
except Exception as e: out["egress"]=str(e)
# SRV
try:
    subprocess.run(["pip","install","-q","dnspython"],check=False)
    import dns.resolver
    for d in ["cluster0.0h7jj.mongodb.net","ksiegoboty.0h7jj.mongodb.net"]:
        out.setdefault("srv",{})[d]=[f"{r.target}:{r.port}" for r in dns.resolver.resolve("_mongodb._tcp."+d,"SRV")]
except Exception as e: out["srv_err"]=str(e)
# controls: outbound path to internet on port 27017 / arbitrary
out["ctl"]={}
for h,p in [("portquiz.net",27017),("1.1.1.1",27017),("portquiz.net",80),("portquiz.net",22)]:
    out["ctl"][f"{h}:{p}"]=tcp(h,p,8)
# http to portquiz 27017 (banner)
try:
    out["portquiz27017_http"]=subprocess.run(["curl","-s","-m","10","http://portquiz.net:27017/"],capture_output=True,text=True).stdout[:200]
except Exception as e: out["portquiz27017_http"]=str(e)
# atlas shard 27017 again with 15s, both ip and name, plus alternate 27016/27018
out["atlas"]={}
for h in ["34.82.80.92","cluster0-shard-00-00.0h7jj.mongodb.net","74.248.234.76","20.215.234.121","134.112.57.197","34.127.16.141","34.168.142.61"]:
    out["atlas"][f"{h}:27017"]=tcp(h,27017,15)
# does any of these IPs answer on 80/443 (path alive)?
for h in ["34.82.80.92","74.248.234.76","20.215.234.121"]:
    out["atlas"][f"{h}:443"]=tcp(h,443,6)
open("ctl.json","w").write(json.dumps(out,indent=1,default=str))
print(json.dumps(out,indent=1,default=str))
