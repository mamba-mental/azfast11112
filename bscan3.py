#!/usr/bin/env python3
# Azure Blob `data` container text/byte credential scanner (GH Actions), hash-sharded.
# env: PREFIX, SHARD_I, SHARD_N, THREADS, BUDGET_MIN, OUTDIR, EXT_ONLY, SKIP_MEDIA, SAS, PAGE
import os, sys, io, re, json, time, base64, threading, zlib, urllib.parse
from concurrent.futures import ThreadPoolExecutor
import requests
import xml.etree.ElementTree as ET

ACCOUNT = 'ksiegoboty'
BASE = f'https://{ACCOUNT}.blob.core.windows.net/data/'
PREFIX = os.environ.get('PREFIX', 'customized_tool_logs/')
SAS = os.environ.get('SAS', '')
SHARD_I = int(os.environ.get('SHARD_I', '0'))
SHARD_N = int(os.environ.get('SHARD_N', '1'))
THREADS = int(os.environ.get('THREADS', '32'))
BUDGET_MIN = float(os.environ.get('BUDGET_MIN', '55'))
PAGE = int(os.environ.get('PAGE', '2000'))
OUT = os.environ.get('OUTDIR', 'out')
EXT_ONLY = [e.strip().lower().lstrip('.') for e in os.environ.get('EXT_ONLY', '').split(',') if e.strip()]
SKIP_MEDIA = os.environ.get('SKIP_MEDIA', '0') == '1'
MEDIA = {'png','jpg','jpeg','gif','webp','avif','bmp','tif','tiff','mp4','mov','avi','mkv','mp3','wav','ogg','heic','svg','ico','webm'}
os.makedirs(OUT, exist_ok=True)
T0 = time.time(); DEADLINE = T0 + BUDGET_MIN * 60
lock = threading.Lock()
hits_f = open(os.path.join(OUT, 'hits.jsonl'), 'a')
proc_f = open(os.path.join(OUT, 'processed.txt'), 'a')
fail_f = open(os.path.join(OUT, 'failed.txt'), 'a')
counts = {'done': 0, 'bytes': 0, 'errors': 0, 'hit_objs': 0, 'pdfs': 0, 'office': 0, 'listed': 0, 'skipped_ext': 0}
errors = []

KEY_RE = re.compile(r'(sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-svcacct-[A-Za-z0-9_\-]{20,}|sk-admin-[A-Za-z0-9_\-]{20,}|sk-or-v1-[A-Za-z0-9_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}|AIzaSy[A-Za-z0-9_\-]{30,}|gsk_[A-Za-z0-9_\-]{20,}|pplx-[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|GOCSPX-[A-Za-z0-9_\-]{20,}|ya29\.[A-Za-z0-9_\-\.]{20,}|sk-[A-Za-z0-9]{32,}|r8_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})')
ASSIGN_RE = re.compile(r'(?i)([A-Za-z0-9_\-]{0,40}(?:API_?KEY|APIKEY|ACCESS_?TOKEN|AUTH_?TOKEN|_TOKEN|_SECRET|BASE_?URL|ENDPOINT)[A-Za-z0-9_\-]{0,20})\s*[=:]\s*["\']?([^\s"\'<>,;]{12,300})')
BEARER_RE = re.compile(r'Authorization\s*[:=]\s*["\']?Bearer\s+([A-Za-z0-9_\-\.~+/=]{16,})')
HDRKEY_RE = re.compile(r'(?i)(x-api-key|api-key|apikey|anthropic-api-key|openai-api-key)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.~+/=]{16,})')
MONGO_RE = re.compile(r'mongodb(?:\+srv)?://[^\s"\'<>]{10,200}')
SA_RE = re.compile(r'(type\s*["\']?\s*[:=]\s*["\']?service_account|private_key_id|BEGIN (?:RSA )?PRIVATE KEY|client_email|iam\.gserviceaccount\.com|aiplatform\.googleapis\.com)')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])')
HEX_RE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{40,})(?![0-9a-fA-F])')
NOISE = re.compile(r'(?i)(example|placeholder|your[_\-]?key|xxxx|sample|\.\.\.|\$\{|%s|%d|base64,|/images/|avatar)')
PRINTABLE = re.compile(rb'[\x20-\x7e]{16,}')

def burl(name):
    return BASE + '/'.join(urllib.parse.quote(p, safe='') for p in name.split('/')) + '?' + SAS

def xml_text(b, names):
    try:
        import zipfile
        z = zipfile.ZipFile(io.BytesIO(b))
        parts = []
        for nm in z.namelist():
            low = nm.lower()
            if any(low.endswith(s) or s in low for s in names):
                try: parts.append(z.read(nm).decode('utf-8', 'ignore'))
                except Exception: pass
        return '\n'.join(parts)
    except Exception:
        return ''

def office_text(b):
    t = xml_text(b, ('word/document', 'sharedstrings', 'sheet', 'slide', 'content.xml', 'ppt/presentation'))
    return re.sub(r'<[^>]+>', ' ', t)

def parquet_text(b):
    try:
        import pyarrow.parquet as pq
        t = pq.read_table(io.BytesIO(b))
        parts = []
        for col in t.column_names:
            arr = t[col]
            try:
                vals = arr.to_pylist()
            except Exception:
                continue
            for v in vals[:20000]:
                if isinstance(v, str): parts.append(v)
                elif isinstance(v, dict): parts.append(json.dumps(v, ensure_ascii=False))
                elif v is not None and not isinstance(v,(int,float,bool)): parts.append(str(v))
        return '\n'.join(parts)
    except Exception:
        return ''

def pdf_text(b):
    try:
        import pymupdf
        doc = pymupdf.open(stream=b, filetype='pdf'); parts = []
        for i in range(min(doc.page_count, 80)):
            try: parts.append(doc[i].get_text())
            except Exception: pass
        doc.close()
        return '\n'.join(parts)
    except Exception:
        return ''

def match(text, name):
    out = []; t = text or ''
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

S = requests.Session()
S.headers.update({'User-Agent': 'curl/8'})
S.mount('https://', requests.adapters.HTTPAdapter(pool_connections=64, pool_maxsize=64))

def ext_of(name):
    fn = name.rsplit('/', 1)[-1]
    return fn.rsplit('.', 1)[-1].lower() if '.' in fn else ''

def process(name, size):
    if time.time() > DEADLINE: return
    try:
        r = S.get(burl(name), timeout=60)
        if r.status_code != 200:
            with lock:
                counts['errors'] += 1; errors.append('http%d %s' % (r.status_code, name[-60:])); fail_f.write(name+'\n'); fail_f.flush()
            return
        b = r.content
        txt = ''; kind = ''
        if b[:4] == b'PAR1':
            txt = parquet_text(b); kind = 'parquet'
        elif b[:5] == b'%PDF-':
            txt = pdf_text(b); kind = 'pdf'
        elif b[:4] == b'PK\x03\x04':
            mt = office_text(b)
            if len(mt) > 20:
                txt = mt; kind = 'office'
        if not txt.strip():
            txt = b.decode('utf-8', 'ignore')
        pr = '\n'.join(s.decode('latin-1', 'ignore') for s in PRINTABLE.findall(b)[:6000])
        ms = match(txt[:400000], name) + match(pr[:400000], name)
        seen = set(); um = []
        for h in ms:
            if h[0] in seen: continue
            seen.add(h[0]); um.append(h)
        with lock:
            counts['done'] += 1; counts['bytes'] += len(b)
            if kind == 'pdf': counts['pdfs'] += 1
            if kind == 'office': counts['office'] += 1
            if kind == 'parquet': counts['office'] += 1
            proc_f.write(name+'\n'); proc_f.flush()
            if um:
                counts['hit_objs'] += 1
                hits_f.write(json.dumps({'object': name, 'size': size, 'hits': um, 'text_head': txt[:2500]}, ensure_ascii=False)+'\n'); hits_f.flush()
    except Exception as ex:
        with lock:
            counts['errors'] += 1; errors.append(repr(ex)[:100]+' '+name[-60:]); fail_f.write(name+'\n'); fail_f.flush()

def read_manifest(path):
    import gzip, os
    if not os.path.exists(path):
        print('MANIFEST MISSING', path, flush=True); return []
    op = gzip.open if path.endswith('.gz') else open
    out = []
    with op(path, 'rt', errors='ignore') as f:
        for line in f:
            line = line.rstrip('\n')
            if not line: continue
            parts = line.split('\t')
            name = parts[0]
            sz = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            out.append((name, sz))
    return out

def main():
    MANIFEST = os.environ.get('MANIFEST', '')
    if MANIFEST:
        listed = read_manifest(MANIFEST)
        counts['listed'] = -1
        print('manifest', MANIFEST, 'target', len(listed), 'bytes', sum(s for _, s in listed), flush=True)
        with ThreadPoolExecutor(max_workers=THREADS) as ex:
            fs = [ex.submit(process, name, sz) for name, sz in listed]
            for i, f in enumerate(fs):
                f.result()
                if (i+1) % 1000 == 0: print('progress %d/%d %.0fs' % (i+1, len(fs), time.time()-T0), flush=True)
        summary = {'manifest': MANIFEST, 'target': len(listed), 'counts': counts, 'errors': errors[:60], 'secs': round(time.time()-T0, 1)}
        json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w'), ensure_ascii=False, indent=1)
        print(json.dumps(summary)[:3000], flush=True)
        return
    listed = []; n = 0; tot = 0
    marker = ''
    while True:
        url = f'https://{ACCOUNT}.blob.core.windows.net/data?restype=container&comp=list&prefix={urllib.parse.quote(PREFIX)}&maxresults={PAGE}&{SAS}'
        if marker: url += '&marker=' + urllib.parse.quote(marker)
        rr = S.get(url, timeout=90)
        if rr.status_code != 200:
            print('LIST FAIL', rr.status_code, rr.text[:400], flush=True); break
        root = ET.fromstring(rr.content)
        marker = root.findtext('NextMarker') or ''
        for it in root.findall('.//Blob'):
            name = it.findtext('Name'); sz = int(it.findtext('Properties/Content-Length') or '0')
            n += 1
            if SHARD_N > 1 and zlib.crc32(name.encode()) % SHARD_N != SHARD_I: continue
            e = ext_of(name)
            if EXT_ONLY and e not in EXT_ONLY: counts['skipped_ext'] += 1; continue
            if SKIP_MEDIA and e in MEDIA: counts['skipped_ext'] += 1; continue
            listed.append((name, sz)); tot += sz
        print('listed_total', n, 'picked', len(listed), '%.0fs' % (time.time()-T0), 'marker', bool(marker), flush=True)
        if not marker: break
        if time.time() > DEADLINE: print('LIST BUDGET OUT', flush=True); break
    print('target', len(listed), 'threads', THREADS, 'prefix', PREFIX, 'shard', SHARD_I, '/', SHARD_N, flush=True)
    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        fs = [ex.submit(process, name, sz) for name, sz in listed]
        for i, f in enumerate(fs):
            f.result()
            if (i+1) % 1000 == 0: print('progress %d/%d %.0fs' % (i+1, len(fs), time.time()-T0), flush=True)
    counts['listed'] = n
    summary = {'prefix': PREFIX, 'shard': [SHARD_I, SHARD_N], 'ext_only': EXT_ONLY, 'skip_media': SKIP_MEDIA,
               'target': len(listed), 'bytes_target': tot, 'counts': counts, 'errors': errors[:60], 'secs': round(time.time()-T0, 1)}
    json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w'), ensure_ascii=False, indent=1)
    print(json.dumps(summary)[:3000], flush=True)

main()
