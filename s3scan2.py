#!/usr/bin/env python3
# Pass-2 OCR: downscale, psm3 + psm11, plus raw-byte string + base64/hex decode matching.
import os, sys, io, re, json, time, base64, threading, subprocess
from concurrent.futures import ThreadPoolExecutor
import boto3
from botocore.config import Config

ak, sk = base64.b64decode(os.environ['CREDS_B64']).decode().split(':')
C = boto3.session.Session(aws_access_key_id=ak, aws_secret_access_key=sk, region_name=os.environ.get('REGION','us-west-2')).client(
    's3', config=Config(max_pool_connections=32, retries={'max_attempts':4}, read_timeout=90, connect_timeout=10))
ITEMS = json.loads(base64.b64decode(os.environ['ITEMS_B64']).decode())
THREADS = int(os.environ.get('THREADS','6'))
OUT = os.environ.get('OUTDIR','out'); os.makedirs(OUT, exist_ok=True)
lock = threading.Lock()
hits_f = open(os.path.join(OUT,'hits.jsonl'),'a'); proc_f = open(os.path.join(OUT,'processed.tsv'),'a')
counts = {'done':0,'hit_objs':0,'errors':0,'empty_text':0}
errors = []

KEY_RE = re.compile(r'(sk-ant-[A-Za-z0-9_\-]{16,}|sk-proj-[A-Za-z0-9_\-]{16,}|sk-svcacct-[A-Za-z0-9_\-]{16,}|sk-admin-[A-Za-z0-9_\-]{16,}|sk-or-v1-[A-Za-z0-9_\-]{16,}|xai-[A-Za-z0-9_\-]{16,}|AIzaSy[A-Za-z0-9_\-]{30,}|gsk_[A-Za-z0-9_\-]{16,}|pplx-[A-Za-z0-9_\-]{16,}|hf_[A-Za-z0-9]{20,}|BedrockAPIKey-[A-Za-z0-9_\-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|GOCSPX-[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-\.]{16,}|sk-[A-Za-z0-9]{32,})')
ASSIGN_RE = re.compile(r'(?i)([A-Za-z0-9_\-]{0,40}(?:API_?KEY|APIKEY|ACCESS_?TOKEN|AUTH_?TOKEN|_TOKEN|_SECRET|BASE_?URL|ENDPOINT)[A-Za-z0-9_\-]{0,20})\s*[=:]\s*["\']?([^\s"\'<>,;]{12,300})')
BEARER_RE = re.compile(r'Authorization\s*[:=]\s*["\']?Bearer\s+([A-Za-z0-9_\-\.~+/=]{16,})')
HDRKEY_RE = re.compile(r'(?i)(x-api-key|api-key|apikey|anthropic-api-key|openai-api-key)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.~+/=]{16,})')
MONGO_RE = re.compile(r'mongodb(?:\+srv)?://[^\s"\'<>]{10,200}')
SA_RE = re.compile(r'(type\s*["\']?\s*[:=]\s*["\']?service_account|private_key_id|BEGIN (?:RSA )?PRIVATE KEY|client_email|iam\.gserviceaccount\.com|aiplatform\.googleapis\.com)')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])')
HEX_RE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{40,})(?![0-9a-fA-F])')
NOISE = re.compile(r'(?i)(example|placeholder|your[_\-]?key|xxxx|sample|\.\.\.|\$\{|%s|%d|base64,|/images/|avatar)')
PRINTABLE = re.compile(rb'[\x20-\x7e]{16,}')

def ocr(b, psm):
    p = subprocess.run(['tesseract','stdin','stdout','--psm',psm,'-l','eng'], input=b, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=240, env=dict(os.environ, OMP_THREAD_LIMIT='1'))
    return p.stdout.decode('utf-8','ignore')

def prep(b):
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(b)).convert('L')
        w,h = im.size
        m = max(w,h)
        if m > 2200:
            s = 2200.0/m
            im = im.resize((int(w*s), int(h*s)))
        buf = io.BytesIO(); im.save(buf, format='PNG'); return buf.getvalue(), max(w,h)
    except Exception:
        return b, -1

def match(t, name):
    out=[]
    for rx in (KEY_RE,):
        for m in rx.finditer(t): out.append([m.group(1)[:400], name, 'KEY_RE'])
    for m in ASSIGN_RE.finditer(t):
        v=m.group(2)
        if len(v)>=12 and not v.lower().startswith(('http','true','false','none','null','urn','string')):
            out.append([m.group(1)+'='+v, name, 'ASSIGN'])
    for m in BEARER_RE.finditer(t): out.append(['Bearer:'+m.group(1), name, 'BEARER'])
    for m in HDRKEY_RE.finditer(t): out.append([m.group(1)+':'+m.group(2), name, 'HDRKEY'])
    for m in MONGO_RE.finditer(t): out.append([m.group(0), name, 'MONGO'])
    mm=SA_RE.search(t)
    if mm: out.append(['SA_JSON_FEATURE', name, 'SA'])
    for rx, dec in ((B64_RE, lambda s: base64.b64decode(s+'='*(-len(s)%4))), (HEX_RE, lambda s: bytes.fromhex(s))):
        for m in list(rx.finditer(t))[:80]:
            try: s2=dec(m.group(1)).decode('utf-8','ignore')
            except Exception: continue
            m2=KEY_RE.search(s2)
            if m2: out.append([m2.group(1)+' [decoded]', name, 'DECODED'])
    return [o for o in out if not NOISE.search(o[0])]

def work(it):
    bucket,key,size = it[0],it[1],int(it[2])
    try:
        b = C.get_object(Bucket=bucket, Key=key)['Body'].read()
        png, dim = prep(b)
        t = ocr(png,'3') + '\n' + ocr(png,'11')
        pr = '\n'.join(s.decode('latin-1','ignore') for s in PRINTABLE.findall(b)[:8000])
        ms = match(t, key) + match(pr, key)
        seen=set(); um=[]
        for h in ms:
            if h[0] in seen: continue
            seen.add(h[0]); um.append(h)
        with lock:
            counts['done']+=1
            if len(t.strip())<20: counts['empty_text']+=1
            proc_f.write('%s\t%d\t%d\t%d\t%d\n' % (key,len(b),dim,len(t),len(um))); proc_f.flush()
            if um:
                counts['hit_objs']+=1
                hits_f.write(json.dumps({'bucket':bucket,'object':key,'size':len(b),'dim':dim,'hits':um,'text_head':t[:2000]},ensure_ascii=False)+'\n'); hits_f.flush()
    except Exception as e:
        with lock:
            counts['errors']+=1; errors.append(repr(e)[:100]+' '+key[-50:])

with ThreadPoolExecutor(max_workers=THREADS) as ex:
    list(ex.map(work, ITEMS))
json.dump({'counts':counts,'target':len(ITEMS),'errors':errors[:10]}, open(os.path.join(OUT,'summary.json'),'w'), indent=1)
print('SUMMARY',json.dumps(counts),flush=True)
