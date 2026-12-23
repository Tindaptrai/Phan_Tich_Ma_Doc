import sys, collections, random, hashlib, json, re, gzip
from pathlib import Path
from fetch import file, lines, TYPES, WEEKS

def eligible(a):
    head=a.get("header") or {};flags=head.get('coff',{}).get('characteristics',[])
    opt=head.get('optional',{})
    return ('EXECUTABLE_IMAGE' in flags and 'DLL' not in flags and 'SYSTEM' not in flags
        and opt.get('magic') in (267,523)
        and opt.get('subsystem') in ('IMAGE_SUBSYSTEM_WINDOWS_GUI','IMAGE_SUBSYSTEM_WINDOWS_CUI')
        and a['general']['is_pe']==1 and a['general']['start_bytes'][:2]==[77,90]
        and 0<a['general']['size']<=20*1024*1024 and a.get('label') in (0,1)
        and re.fullmatch('[0-9a-f]{64}',a['sha256']) and a['section']['sections'])

def generate(d,split,expanded=True):
    seen=set(); stats={}
    if split=='test':
        seen.update(json.loads((d/'ids_train.json').read_text()))
    groups=collections.defaultdict(list)
    chunks=json.loads((d/(split+'_chunks.json')).read_text())
    for typ in TYPES:
        for idx in WEEKS[split]:
            p=file(d,typ,split,idx)
            rec=chunks.pop(0)
            assert rec['zip']==typ+'_'+split+'.zip' and hashlib.sha256(p.read_bytes()).hexdigest()==rec['sha256_deflate_prefix']
            role='test' if split=='test' else 'val' if idx>=48 else 'fit'
            count=collections.Counter()
            for a in lines(p):
                count['scanned']+=1
                if not eligible(a):continue
                if a['sha256'] in seen:count['dup']+=1;continue
                seen.add(a['sha256']);count[str(a['label'])]+=1
                assert a['file_type']==typ
                use={k:a[k] for k in ['sha256','week_id','label','file_type','first_submission_date','general','header','section','datadirectories','histogram','imports','strings']}
                use['strings']={k:a['strings'][k] for k in ['numstrings','avlength']}
                groups[role,typ,a['label'],idx].append(use)
            print(p.name,dict(count),flush=True);stats[p.name]=dict(count)
    (d/('stats_'+split+'.json')).write_text(json.dumps(stats,indent=2))
    (d/('ids_'+split+'.json')).write_text(json.dumps(sorted(seen)))
    for role in (['test'] if split=='test' else ['fit','val']):
        selected=[]
        for typ,budget in zip(TYPES,(([3600,3060,2340] if expanded else [2000,1700,1300]) if role=='fit' else [400,340,260] if role=='val' else [800,680,520])):
            for label in (0,1):
                pool=[r for (key,t,y,idx),l in groups.items() if (key,t,y)==(role,typ,label) for r in l]
                print(role,typ,label,len(pool),budget,flush=True)
                pool.sort(key=lambda r:hashlib.sha256(('AgentRF21'+r['sha256']).encode()).digest())
                if len(pool)<budget:raise ValueError('insufficient eligible data')
                selected.extend(pool[:budget])
        random.Random(198).shuffle(selected)
        with gzip.open(d/(role+'.jsonl.gz'),'wt',encoding='utf-8',compresslevel=2) as out:
            for a in selected:out.write(json.dumps(a,separators=(',',':'))+'\n')
if __name__=='__main__':generate(Path(sys.argv[1]),sys.argv[2], '--pilot' not in sys.argv)
