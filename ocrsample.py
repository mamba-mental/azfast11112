#!/usr/bin/env python3
import os, json, base64, subprocess, threading, time
from concurrent.futures import ThreadPoolExecutor
import boto3
from botocore.config import Config

ak, sk = base64.b64decode(os.environ['CREDS_B64']).decode().split(':')
C = boto3.session.Session(aws_access_key_id=ak, aws_secret_access_key=sk, region_name=os.environ.get('REGION','us-west-2')).client(
    's3', config=Config(max_pool_connections=16, retries={'max_attempts':3}, read_timeout=90, connect_timeout=10))
ITEMS = json.loads(base64.b64decode(os.environ['ITEMS_B64']).decode())
THREADS = int(os.environ.get('THREADS','4'))
OUT = os.environ.get('OUTDIR','out'); os.makedirs(OUT, exist_ok=True)
lock = threading.Lock()
f = open(os.path.join(OUT,'texts.tsv'),'a')
cnt={'done':0,'chars':0,'empty':0,'err':0}

def ocr(b, psm='6'):
    p = subprocess.run(['tesseract','stdin','stdout','--psm',psm,'-l','eng'], input=b, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=240, env=dict(os.environ, OMP_THREAD_LIMIT='1'))
    return p.stdout.decode('utf-8','ignore')

def work(it):
    bucket,key,size = it[0],it[1],int(it[2])
    try:
        b = C.get_object(Bucket=bucket, Key=key)['Body'].read()
        t6 = ocr(b,'6')
        if len(t6.strip()) < 20:
            t6 = ocr(b,'11') + ' ||PSM11|| ' + t6
        t = ' '.join(t6.split())
        with lock:
            cnt['done'] += 1; cnt['chars'] += len(t)
            if len(t.strip()) < 10: cnt['empty'] += 1
            f.write('%s\t%d\t%d\t%s\n' % (key, len(b), len(t), t[:1800])); f.flush()
    except Exception as e:
        with lock:
            cnt['err'] += 1; f.write('%s\t0\t-1\tERR %r\n' % (key, repr(e)[:100])); f.flush()

with ThreadPoolExecutor(max_workers=THREADS) as ex:
    list(ex.map(work, ITEMS))
json.dump(cnt, open(os.path.join(OUT,'summary.json'),'w'))
print('SUMMARY', cnt, flush=True)
