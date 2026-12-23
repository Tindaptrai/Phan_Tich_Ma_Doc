"""Read bounded prefixes of weekly JSONL members. No extraction or execution of samples."""
import sys, io, time, json, struct, zlib, hashlib, zipfile, concurrent.futures, urllib.request
from pathlib import Path
REV='3d23efef7c0f0b702c5024400cfff4c3744a3832'
BASE='https://huggingface.co/datasets/joyce8/EMBER2024/resolve/'+REV+'/'
TYPES=['Win32','Win64','Dot_Net']
WEEKS={'train':[0,5,10,15,20,25,30,35,40,44,48,51], 'test':[0,4,8,11]}
def part(url,start,end,total):
    for retry in range(5):
        try:
            req=urllib.request.Request(url,headers={'Range':f'bytes={start}-{end}'})
            with urllib.request.urlopen(req,timeout=90) as r:
                if r.status!=206 or r.headers['Content-Range']!=f'bytes {start}-{end}/{total}': raise ValueError('bad range')
                b=r.read(end-start+2)
                if len(b)!=end-start+1: raise ValueError('short transfer')
                return b
        except Exception as e:
            if retry==4: raise
            print('retry',start,type(e).__name__,flush=True);time.sleep(2+retry*2)

class Tail(io.BytesIO):
    def __init__(self,data,total):
        self.offset=total-len(data)
        super().__init__(data)
    def tell(self):return self.offset+super().tell()
    def seek(self,n,whence=0):
        super().seek(n-self.offset if whence==0 else n,whence)
        return self.tell()

def download(task):
    url,size,f,p,n=task
    if not p.exists():
        b=part(url,f.header_offset,f.header_offset+n-1,size)
        if b[:4]!=b'PK\x03\x04' or f.compress_type!=8: raise ValueError('bad member')
        m,k=struct.unpack_from('<HH',b,26)
        if b[30:30+m].decode()!=f.filename:raise ValueError('name mismatch')
        chunk=b[30+m+k:30+m+k+f.compress_size]
        tmp=p.with_suffix('.part')
        tmp.write_bytes(chunk)
        tmp.replace(p)
    h=hashlib.sha256(p.read_bytes()).hexdigest()
    print(p.name,p.stat().st_size,h[:12],flush=True)
    return dict(zip=url.split('/')[-1],filename=f.filename,offset=f.header_offset,range_length=n,sha256_deflate_prefix=h)
def lines(p):
    z=zlib.decompressobj(-15);pending=b''
    with p.open('rb') as f:
        for b in iter(lambda:f.read(65536),b''):
            block=z.decompress(b,32*1024*1024)
            if z.unconsumed_tail: raise ValueError('excess expansion')
            *records,pending=(pending+block).split(b'\n')
            for line in records:
                if line.strip():yield json.loads(line)
            if len(pending)>16000000:raise ValueError('unexpected line length')
    if z.eof and pending.strip():yield json.loads(pending)
def file(d,t,split,i):return d/f'{t}_{split}_{i:02}.deflate'
def fetch(d,split):
    d.mkdir(exist_ok=True,parents=True)
    info=json.loads(Path(__file__).with_name('source.json').read_text())
    tasks=[]
    for t in TYPES:
        name=t+'_'+split+'.zip';size=info[name]['size'];url=BASE+name
        tail=part(url,size-65536,size-1,size)
        with zipfile.ZipFile(Tail(tail,size)) as arc:
            members=sorted(arc.infolist(),key=lambda x:x.filename)
            for i in WEEKS[split]:
                f=members[i]
                assert f.filename.endswith('_'+t+'_'+split+'.jsonl')
                n=min((10 if t=='Dot_Net' else 18)*1024**2,30+len(f.filename)+f.compress_size)
                tasks.append((url,size,f,file(d,t,split,i),n))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:result=list(pool.map(download,tasks))
    (d/(split+'_chunks.json')).write_text(json.dumps(result,indent=2))
if __name__=='__main__':fetch(Path(sys.argv[1]),sys.argv[2])
