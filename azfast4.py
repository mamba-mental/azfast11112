#!/usr/bin/env python3
# Azure Blob data/conversation image credential scanner (GH Actions) - v2
# Fix: OMP_THREAD_LIMIT=1 per tesseract invocation (avoids 10 threads x OMP blowing up 4 vCPU),
# low concurrency, per-object fallbacks, printable-string extraction.
# env: KIND(img|pdf), MANIFEST, THREADS, BUDGET_MIN, OUTDIR
import os, sys, io, re, json, time, base64, subprocess, tempfile, threading, urllib.parse
from concurrent.futures import ThreadPoolExecutor
import requests

ACCOUNT = 'ksiegoboty'
BASE = f'https://{ACCOUNT}.blob.core.windows.net/data/'
KIND = os.environ.get('KIND', 'img')
MANIFEST = os.environ.get('MANIFEST', '')
THREADS = int(os.environ.get('THREADS', '4'))
BUDGET_MIN = float(os.environ.get('BUDGET_MIN', '100'))
OUT = os.environ.get('OUTDIR', 'out')
os.makedirs(OUT, exist_ok=True)
T0 = time.time(); DEADLINE = T0 + BUDGET_MIN * 60
lock = threading.Lock()
hits_f = open(os.path.join(OUT, 'hits.jsonl'), 'a')
txt_f = open(os.path.join(OUT, 'texts.jsonl'), 'a')
proc_f = open(os.path.join(OUT, 'processed.txt'), 'a')
fail_f = open(os.path.join(OUT, 'failed.txt'), 'a')
counts = {'done': 0, 'bytes': 0, 'errors': 0, 'timeouts': 0, 'hit_objs': 0, 'ocr_pages': 0, 'recovered': 0}
errors = []
KEY_RE = re.compile(r'(sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-svcacct-[A-Za-z0-9_\-]{20,}|sk-admin-[A-Za-z0-9_\-]{20,}|sk-or-v1-[A-Za-z0-9_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}|AIzaSy[A-Za-z0-9_\-]{30,}|gsk_[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|BedrockAPIKey-[A-Za-z0-9_\-]{10,}|AWS_BEARER_TOKEN_BEDROCK|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|GOCSPX-[A-Za-z0-9_\-]{20,}|ya29\.[A-Za-z0-9_\-\.]{20,}|sk-[A-Za-z0-9]{32,})')
HDR_RE = re.compile(r'(?i)(x-api-key|api-key|apikey|anthropic-api-key|openai-api-key)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.~+/=]{16,})')
SA_FEATS = ['"type"', 'private_key', 'private_key_id', 'client_email', 'token_uri', 'project_id', 'auth_provider_x509_cert_url', 'service_account']
B64_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])')
HEX_RE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{40,})(?![0-9a-fA-F])')
ASSIGN_RE = re.compile(r'(?i)([A-Za-z0-9_\-]{0,40}(?:API_?KEY|APIKEY|ACCESS_?TOKEN|AUTH_?TOKEN|_TOKEN|_SECRET|BASE_?URL|ENDPOINT)[A-Za-z0-9_\-]{0,20})\s*[=:]\s*["\']?([^\s"\'<>,;]{12,300})')
BEARER_RE = re.compile(r'Authorization\s*[:=]\s*["\']?Bearer\s+([A-Za-z0-9_\-\.~+/=]{16,})')
SA_RE = re.compile(r'(type\s*["\']?\s*[:=]\s*["\']?service_account|private_key_id|BEGIN (?:RSA )?PRIVATE KEY|client_email|iam\.gserviceaccount\.com|aiplatform\.googleapis\.com)')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])')
HEX_RE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{40,})(?![0-9a-fA-F])')
NOISE = re.compile(r'(?i)(example|placeholder|your[_\-]?key|xxxx|sample|test[_\-]?key|\.\.\.|\$\{|%s|%d|base64,|/images/|avatar)')
SUSP = re.compile(r'(?i)(api[_\-]?key|apikey|token|secret|sk-|sk_|AIza|xai-|gsk_|pplx|hf_|bearer|openai|anthropic|moonshot|deepseek|gemini|vertex|service_account|private_key|password|AccountKey)')
PRINTABLE = re.compile(rb'[\x20-\x7e]{12,}')

def burl(name): return BASE + '/'.join(urllib.parse.quote(p, safe='') for p in name.split('/'))

def match(text, name, extra=''):
    out = []; t = text or ''
    def add(v, ctx): out.append((v[:400], name, ctx[:600].replace('\n', ' ')))
    for m in KEY_RE.finditer(t): add(m.group(1), t[max(0,m.start()-120):m.end()+120])
    for m in ASSIGN_RE.finditer(t):
        v=m.group(2)
        if len(v)>=12 and not v.lower().startswith(('http','true','false','none','null','urn')): add(m.group(1)+'='+v, t[max(0,m.start()-100):m.end()+100])
    for m in BEARER_RE.finditer(t): add('Bearer:'+m.group(1), t[max(0,m.start()-100):m.end()+100])
    for m in HDR_RE.finditer(t): add('HDR:'+m.group(1)+':'+m.group(2), t[max(0,m.start()-100):m.end()+100])
    mm=SA_RE.search(t)
    if mm: add('SA_JSON_FEATURE', t[max(0,mm.start()-200):mm.start()+400])
    nf=sum(1 for f in SA_FEATS if f in t)
    if nf>=4: add('SA_JSON_FEATS=%d'%nf, t[max(0,t.find('private_key')-200):][:600])
    for rx,dec in ((B64_RE,lambda s: base64.b64decode(s+'='*(-len(s)%4))),(HEX_RE,lambda s: bytes.fromhex(s))):
        for m in list(rx.finditer(t))[:40]:
            try: s2=dec(m.group(1)).decode('utf-8','ignore')
            except Exception: continue
            m2=KEY_RE.search(s2)
            if m2: add(m2.group(1)+' [decoded]', s2[max(0,m2.start()-80):m2.end()+80])
    return [o for o in out if not NOISE.search(o[0])]

TD = tempfile.mkdtemp(prefix='azf')
ENV = dict(os.environ, OMP_THREAD_LIMIT='1', OMP_NUM_THREADS='1')
_seq = [0]
def _tmpname():
    with lock:
        _seq[0]+=1; n=_seq[0]
    return os.path.join(TD,'x%d_%d.png'%(threading.get_ident()%997,n))

def ocr_bytes(b, maxdim, psm, timeout=25):
    from PIL import Image, ImageOps
    im = Image.open(io.BytesIO(b)); im = ImageOps.exif_transpose(im)
    if im.mode not in ('RGB','L'):
        try: im = im.convert('RGB')
        except Exception: im = im.convert('RGBA')
    w,h=im.size; mx=max(w,h)
    if mx>maxdim or mx<900:
        r=float(maxdim)/mx
        try: im=im.resize((max(1,int(w*r)),max(1,int(h*r))))
        except Exception: pass
    p=_tmpname(); im.save(p)
    pr=subprocess.run(['tesseract',p,'stdout','-l','eng','--psm',psm],capture_output=True,timeout=timeout,env=ENV)
    try: os.remove(p)
    except Exception: pass
    return pr.stdout.decode('utf-8','ignore')

def img_text(b):
    """returns (txt, recovered_flag)"""
    rec = False
    try:
        txt = ocr_bytes(b,1600,'3',25)
        with lock: counts['ocr_pages']+=1
    except subprocess.TimeoutExpired:
        with lock: counts['timeouts']+=1
        try:
            txt = ocr_bytes(b,1200,'6',20)
            with lock: counts['ocr_pages']+=1
            rec = True
        except Exception:
            txt = ''
    except Exception as ex:
        errors.append('ocr:'+repr(ex)[:60]); txt = ''
    if (not KEY_RE.search(txt)) and SUSP.search(txt):
        try:
            txt += '\n' + ocr_bytes(b,1800,'6',20)
            with lock: counts['ocr_pages']+=1
        except Exception: pass
    if not txt.strip():
        # printable strings fallback from raw bytes
        try:
            txt = '\n'.join(s.decode('latin-1','ignore') for s in PRINTABLE.findall(b)[:4000])
            rec = True
        except Exception: txt=''
    return txt, rec

def pdf_text(b):
    import pymupdf
    doc=pymupdf.open(stream=b,filetype='pdf'); n=doc.page_count; parts=[]
    for i in range(min(n,30)):
        try:
            t=doc[i].get_text()
        except Exception:
            t=''
        if len(t.strip())<40:
            try:
                pix=doc[i].get_pixmap(dpi=140)
                t2=''
                try:
                    t2=ocr_bytes(pix.tobytes('png'),1600,'6',25)
                except subprocess.TimeoutExpired:
                    with lock: counts['timeouts']+=1
                    t2=ocr_bytes(pix.tobytes('png'),1200,'3',20)
                with lock: counts['ocr_pages']+=1
                t=t+ '\n' + t2
            except Exception as ex: errors.append('pdfocr:'+repr(ex)[:60])
        parts.append(t)
    doc.close(); return '\n'.join(parts)

S = requests.Session()
S.headers.update({'User-Agent':'curl/8'})

def process(name,size):
    if time.time()>DEADLINE: return
    try:
        r=S.get(burl(name),timeout=40)
        if r.status_code!=200:
            with lock: counts['errors']+=1; errors.append('http%d %s'%(r.status_code,name[-40:])); fail_f.write(name+'\n'); fail_f.flush()
            return
        b=r.content
        rec=False
        if KIND=='img':
            txt,rec = img_text(b)
        else:
            txt = pdf_text(b)
        ms=match(txt,name) + match('\n'.join(s.decode('latin-1','ignore') for s in PRINTABLE.findall(b)[:3000]), name)
        # dedupe hits
        seen=set(); um=[]
        for h in ms:
            if h[0] in seen: continue
            seen.add(h[0]); um.append(h)
        with lock:
            counts['done']+=1; counts['bytes']+=len(b)
            if rec: counts['recovered']+=1
            proc_f.write(name+'\n'); proc_f.flush()
            txt_f.write(json.dumps({'object':name,'chars':len(txt),'text':txt[:200000]},ensure_ascii=False)+'\n'); txt_f.flush()
            if um:
                counts['hit_objs']+=1
                hits_f.write(json.dumps({'object':name,'size':size,'hits':um,'text_head':txt[:3000]},ensure_ascii=False)+'\n'); hits_f.flush()
    except Exception as ex:
        with lock:
            counts['errors']+=1; errors.append(repr(ex)[:90]+' '+name[-40:]); fail_f.write(name+'\n'); fail_f.flush()

def main():
    lines=[]
    for line in open(MANIFEST):
        line=line.strip()
        if not line: continue
        p=line.split('\t'); lines.append((p[0], int(p[1]) if len(p)>1 and p[1].isdigit() else 0))
    print('kind',KIND,'target',len(lines),'threads',THREADS,'manifest',MANIFEST,flush=True)
    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        fs=[ex.submit(process,n,s) for n,s in lines]
        for i,f in enumerate(fs):
            f.result()
            if (i+1)%25==0: print('progress %d/%d %.0fs'%(i+1,len(lines),time.time()-T0),flush=True)
    summary={'kind':KIND,'manifest':MANIFEST,'target':len(lines),'counts':counts,'errors':errors[:40],'secs':round(time.time()-T0,1)}
    json.dump(summary,open(os.path.join(OUT,'summary.json'),'w'),ensure_ascii=False,indent=1)
    print(json.dumps(summary)[:2500],flush=True)
main()
