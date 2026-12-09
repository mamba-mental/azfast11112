import os, sys, base64, time, boto3
from botocore.config import Config
from concurrent.futures import ThreadPoolExecutor

creds = os.environ['CREDS_B64']
ak, sk = base64.b64decode(creds).decode().split(':')
buckets = sys.argv[1].split(',')
start_after = sys.argv[2] if len(sys.argv) > 2 else ''
region = os.environ.get('REGION', 'us-west-2')
C = boto3.session.Session(aws_access_key_id=ak, aws_secret_access_key=sk, region_name=region).client(
    's3', config=Config(max_pool_connections=64, retries={'max_attempts': 6, 'mode': 'adaptive'},
                        read_timeout=60, connect_timeout=10))
os.makedirs('out', exist_ok=True)

def do(bucket):
    t0 = time.time(); n = 0; mx = None; pages = 0; nbytes = 0
    f = open(f'out/{bucket}.tsv', 'w')
    kw = dict(Bucket=bucket, MaxKeys=1000)
    if start_after: kw['StartAfter'] = start_after
    pag = C.get_paginator('list_objects_v2')
    for page in pag.paginate(**kw):
        pages += 1
        for o in page.get('Contents', []):
            lm = o['LastModified'].strftime('%Y-%m-%dT%H:%M:%SZ')
            f.write(f"{o['Key']}\t{o['Size']}\t{lm}\t{o.get('ETag','').strip(chr(34))}\n")
            n += 1; nbytes += o['Size']
            if mx is None or lm > mx: mx = lm
        if pages % 20 == 0:
            print(f'  {bucket} pages={pages} objs={n} {time.time()-t0:.0f}s', flush=True)
    f.close()
    print(f'DONE {bucket} objs={n} bytes={nbytes} pages={pages} maxLM={mx} startAfter={start_after!r} {time.time()-t0:.1f}s', flush=True)
    return n

with ThreadPoolExecutor(max_workers=min(5, len(buckets))) as ex:
    for r in ex.map(do, buckets):
        pass
print('ALL DONE', flush=True)
