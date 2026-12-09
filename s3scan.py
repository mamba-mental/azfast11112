#!/usr/bin/env python3
# S3 delta scanner (GH Actions): downloads given (bucket,key) list, extracts text (pdf/office/ocr), regex-scans.
import os, sys, io, re, json, time, base64, threading, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor
import boto3
from botocore.config import Config

creds = base64.b64decode(os.environ['CREDS_B64']).decode()
ak, sk = creds.split(':')
region = os.environ.get('REGION', 'us-west-2')
C = boto3.session.Session(aws_access_key_id=ak, aws_secret_access_key=sk, region_name=region).client(
    's3', config=Config(max_pool_connections=32, retries={'max_attempts': 4}, read_timeout=90, connect_timeout=10))
_raw = base64.b64decode(os.environ['ITEMS_B64'])
if _raw[:2] == b'\x1f\x8b':
    import gzip as _gz; _raw = _gz.decompress(_raw)
ITEMS = json.loads(_raw.decode())
THREADS = int(os.environ.get('THREADS', '4'))
MAXMB = float(os.environ.get('MAXMB', '60'))
OUT = os.environ.get('OUTDIR', 'out')
os.makedirs(OUT, exist_ok=True)
T0 = time.time()
lock = threading.Lock()
hits_f = open(os.path.join(OUT, 'hits.jsonl'), 'a')
proc_f = open(os.path.join(OUT, 'processed.tsv'), 'a')
fail_f = open(os.path.join(OUT, 'failed.txt'), 'a')
counts = {'done': 0, 'bytes': 0, 'errors': 0, 'hit_objs': 0, 'ocr': 0, 'skipped_big': 0}
errors = []

KEY_RE = re.compile(r'(sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-svcacct-[A-Za-z0-9_\-]{20,}|sk-admin-[A-Za-z0-9_\-]{20,}|sk-or-v1-[A-Za-z0-9_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}|AIzaSy[A-Za-z0-9_\-]{30,}|gsk_[A-Za-z0-9_\-]{20,}|pplx-[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9]{20,}|BedrockAPIKey-[A-Za-z0-9_\-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|GOCSPX-[A-Za-z0-9_\-]{20,}|ya29\.[A-Za-z0-9_\-\.]{20,}|sk-[A-Za-z0-9]{32,}|r8_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|sk-[a-f0-9]{32})')
ASSIGN_RE = re.compile(r'(?i)([A-Za-z0-9_\-]{0,40}(?:API_?KEY|APIKEY|ACCESS_?TOKEN|AUTH_?TOKEN|_TOKEN|_SECRET|BASE_?URL|ENDPOINT)[A-Za-z0-9_\-]{0,20})\s*[=:]\s*["\']?([^\s"\'<>,;]{12,300})')
BEARER_RE = re.compile(r'Authorization\s*[:=]\s*["\']?Bearer\s+([A-Za-z0-9_\-\.~+/=]{16,})')
HDRKEY_RE = re.compile(r'(?i)(x-api-key|api-key|apikey|anthropic-api-key|openai-api-key)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.~+/=]{16,})')
MONGO_RE = re.compile(r'mongodb(?:\+srv)?://[^\s"\'<>]{10,200}')
SA_RE = re.compile(r'(type\s*["\']?\s*[:=]\s*["\']?service_account|private_key_id|BEGIN (?:RSA )?PRIVATE KEY|client_email|iam\.gserviceaccount\.com|aiplatform\.googleapis\.com)')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])')
HEX_RE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{40,})(?![0-9a-fA-F])')
NOISE = re.compile(r'(?i)(example|placeholder|your[_\-]?key|xxxx|sample|\.\.\.|\$\{|%s|%d|base64,|/images/|avatar)')
PRINTABLE = re.compile(rb'[\x20-\x7e]{16,}')
IMG = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'tif', 'tiff'}


def ocr_bytes(b, psm='6'):
    try:
        p = subprocess.run(['tesseract', 'stdin', 'stdout', '--psm', psm, '-l', 'eng'],
                           input=b, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=180,
                           env=dict(os.environ, OMP_THREAD_LIMIT='1'))
        return p.stdout.decode('utf-8', 'ignore')
    except Exception:
        return ''


def pdf_text(b):
    try:
        import pymupdf
        doc = pymupdf.open(stream=b, filetype='pdf')
        parts = []
        for i in range(min(doc.page_count, 60)):
            try: parts.append(doc[i].get_text())
            except Exception: pass
        t = '\n'.join(parts)
        if len(t.strip()) < 30:  # image-only pdf -> OCR
            for i in range(min(doc.page_count, 20)):
                try:
                    pix = doc[i].get_pixmap(dpi=150)
                    t += '\n' + ocr_bytes(pix.tobytes('png'))
                except Exception: pass
            doc.close()
            return t, True
        doc.close()
        return t, False
    except Exception:
        return '', False


def office_text(b):
    try:
        import zipfile
        z = zipfile.ZipFile(io.BytesIO(b))
        parts = []
        for nm in z.namelist():
            low = nm.lower()
            if any(s in low for s in ('word/document', 'sharedstrings', 'sheet', 'slide', 'content.xml', 'ppt/presentation')):
                try: parts.append(z.read(nm).decode('utf-8', 'ignore'))
                except Exception: pass
        return re.sub(r'<[^>]+>', ' ', '\n'.join(parts))
    except Exception:
        return ''


def match(text, name):
    out = []
    t = text or ''
    def add(v, ctx): out.append([v[:400], name, ctx[:600].replace('\n', ' ')])
    for m in KEY_RE.finditer(t): add(m.group(1), t[max(0, m.start()-120):m.end()+120])
    for m in ASSIGN_RE.finditer(t):
        v = m.group(2)
        if len(v) >= 12 and not v.lower().startswith(('http', 'true', 'false', 'none', 'null', 'urn', 'string')):
            add(m.group(1)+'='+v, t[max(0, m.start()-100):m.end()+100])
    for m in BEARER_RE.finditer(t): add('Bearer:'+m.group(1), t[max(0, m.start()-100):m.end()+100])
    for m in HDRKEY_RE.finditer(t): add(m.group(1)+':'+m.group(2), t[max(0, m.start()-100):m.end()+100])
    for m in MONGO_RE.finditer(t): add(m.group(0), t[max(0, m.start()-100):m.end()+100])
    mm = SA_RE.search(t)
    if mm: add('SA_JSON_FEATURE', t[max(0, mm.start()-200):mm.start()+400])
    for rx, dec in ((B64_RE, lambda s: base64.b64decode(s+'='*(-len(s) % 4))), (HEX_RE, lambda s: bytes.fromhex(s))):
        for m in list(rx.finditer(t))[:60]:
            try: s2 = dec(m.group(1)).decode('utf-8', 'ignore')
            except Exception: continue
            m2 = KEY_RE.search(s2)
            if m2: add(m2.group(1)+' [decoded]', s2[max(0, m2.start()-80):m2.end()+80])
    return [o for o in out if not NOISE.search(o[0])]


def ext_of(name):
    fn = name.rsplit('/', 1)[-1]
    return fn.rsplit('.', 1)[-1].lower() if '.' in fn else ''


def process(item):
    bucket, key, size = item[0], item[1], int(item[2]) if len(item) > 2 else 0
    try:
        o = C.get_object(Bucket=bucket, Key=key)
        b = o['Body'].read()
        if len(b) > MAXMB * 1024 * 1024:
            with lock:
                counts['skipped_big'] += 1; fail_f.write('BIG %s %s\n' % (bucket, key)); fail_f.flush()
            return
        ext = ext_of(key)
        txt = ''; ocr = False
        if b[:5] == b'%PDF-':
            txt, ocr = pdf_text(b)
        elif b[:4] == b'PK\x03\x04':
            mt = office_text(b)
            if len(mt) > 20: txt = mt
        elif ext in IMG:
            txt = ocr_bytes(b); ocr = True
        if not txt.strip():
            txt = b.decode('utf-8', 'ignore')
        pr = '\n'.join(s.decode('latin-1', 'ignore') for s in PRINTABLE.findall(b)[:8000])
        ms = match(txt[:600000], key) + match(pr[:600000], key)
        seen = set(); um = []
        for h in ms:
            if h[0] in seen: continue
            seen.add(h[0]); um.append(h)
        with lock:
            counts['done'] += 1; counts['bytes'] += len(b)
            if ocr: counts['ocr'] += 1
            proc_f.write('%s\t%s\t%d\t%d\n' % (key, bucket, len(b), len(um))); proc_f.flush()
            if um:
                counts['hit_objs'] += 1
                hits_f.write(json.dumps({'bucket': bucket, 'object': key, 'size': len(b), 'hits': um, 'text_head': txt[:2500]}, ensure_ascii=False)+'\n'); hits_f.flush()
    except Exception as ex:
        with lock:
            counts['errors'] += 1; errors.append(repr(ex)[:120]+' '+key[-70:]); fail_f.write('%s\t%s\n' % (bucket, key)); fail_f.flush()


with ThreadPoolExecutor(max_workers=THREADS) as ex:
    list(ex.map(process, ITEMS))
json.dump({'counts': counts, 'target': len(ITEMS), 'secs': round(time.time()-T0, 1), 'errors': errors[:20]},
          open(os.path.join(OUT, 'summary.json'), 'w'), indent=1)
print('SUMMARY', json.dumps(counts), 'secs', round(time.time()-T0, 1), flush=True)
