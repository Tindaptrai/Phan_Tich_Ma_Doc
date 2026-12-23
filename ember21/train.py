"""Train on development rows, freeze once, then evaluate unseen weeks separately."""
import hashlib, json, csv, sys, gzip, platform, io
from pathlib import Path
from datetime import datetime, timezone
import numpy as np, sklearn, joblib, pefile
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix,roc_auc_score
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'desktop_app'))
from agent_rf_desktop import ember_features as encoder
from fetch import WEEKS,REV,TYPES
SEED=198
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):
    with p.open('x',encoding='utf-8') as f:json.dump(x,f,indent=2,ensure_ascii=False,allow_nan=False)
def read(d,role):
    data=[];rows=[];names=None
    with gzip.open(d/(role+'.jsonl.gz'),'rt',encoding='utf-8') as f:
        for line in f:
            a=json.loads(line)
            v=encoder.vector(a)
            if names is None:names=list(v)
            if list(v)!=names:raise ValueError('Schema order')
            data.append(list(v.values()))
            rows.append([a[k] for k in ['sha256','week_id','file_type','label','first_submission_date']]+[role])
    return rows,np.asarray(data,dtype=np.float32),np.array([r[3] for r in rows]),names
def table(p,rows,scores=None):
    with p.open('x',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(['sha256','week_id','file_type','label','first_submission_date','role']+(['score','prediction'] if scores is not None else []))
        for i,r in enumerate(rows):w.writerow(r+([scores[i],int(scores[i]>=.5)] if scores is not None else []))
def metrics(y,s):
    tn,fp,fn,tp=map(int,confusion_matrix(y,s>=.5,labels=[0,1]).ravel())
    return dict(n=len(y),tp=tp,fp=fp,tn=tn,fn=fn,precision=tp/max(1,tp+fp),recall=tp/(tp+fn),
        f1=2*tp/(2*tp+fn+fp),accuracy=(tp+tn)/len(y),fpr=fp/(tn+fp),roc_auc=float(roc_auc_score(y,s)))
def period(rows):
    return [datetime.fromtimestamp(int(x),timezone.utc).date().isoformat() for x in (min(r[4] for r in rows),max(r[4] for r in rows))]
def confirm(rows):
    if len({x[0] for x in rows})!=len(rows):raise ValueError('SHA overlap')
def fit(d,out):
    if (out/'freeze.json').exists():raise ValueError('Provide a new training directory')
    out.mkdir(parents=True,exist_ok=True)
    rows,x,y,names=read(d,'fit');vr,vx,vy,vnames=read(d,'val')
    confirm(rows+vr)
    assert vnames==names and max(a[4] for a in rows)<min(a[4] for a in vr)
    print(x.shape,vx.shape,period(rows),period(vr),flush=True)
    configs=[dict(n_estimators=200,max_features='sqrt',min_samples_leaf=1),dict(n_estimators=250,max_features=.24,min_samples_leaf=2)]
    best=None;summary=[]
    for cfg in configs:
        model=RandomForestClassifier(random_state=SEED,n_jobs=4,**cfg).fit(x,y)
        scores=model.predict_proba(vx)[:,1]
        m=metrics(vy,scores);summary.append(dict(config=cfg,metrics=m));print(summary[-1],flush=True)
        if best is None or m['f1']>best[0]:best=m['f1'],model,scores,cfg
    _,model,scores,cfg=best
    model.n_jobs=1
    table(out/'development.csv',rows+vr);table(out/'validation.csv',vr,scores)
    joblib.dump(model,out/'forest.joblib',compress=3)
    sha=digest(out/'forest.joblib')
    restored=joblib.load(out/'forest.joblib')
    assert np.allclose(restored.predict_proba(vx)[:,1],scores,rtol=0,atol=1e-12)
    save(out/'freeze.json',dict(model_id='rf-ember21-'+sha[:16],sha256=sha,status='frozen_ember21',feature_names=names,
        schema_version=encoder.SCHEMA,domain=encoder.DOMAIN,encoder_sha256=digest(Path(encoder.__file__)),threshold=.5,seed=SEED,
        config=cfg,selection='max validation F1 at 0.5, first in ties, no refit',experiments=summary,train_n=len(rows),val_n=len(vr),
        source_revision=REV,train_weeks=WEEKS['train'][:-2],validation_weeks=WEEKS['train'][-2:],test_member_indices=WEEKS['test'],
        train_dates=period(rows),val_dates=period(vr),development_sha256=digest(out/'development.csv'),
        versions=dict(python=platform.python_version(),numpy=np.__version__,pefile=pefile.__version__,sklearn=sklearn.__version__,joblib=joblib.__version__)))
    print('FROZEN',sha,flush=True)
def test(d,out):
    if (out/'evaluation.json').exists():raise ValueError('Evaluation already recorded')
    meta=json.loads((out/'freeze.json').read_text())
    assert meta['encoder_sha256']==digest(Path(encoder.__file__)) and meta['development_sha256']==digest(out/'development.csv')
    raw=(out/'forest.joblib').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=meta['sha256']:raise ValueError('Forest hash')
    model=joblib.load(io.BytesIO(raw)) # only use one's own local fit
    with (out/'development.csv').open() as f:dev=list(csv.reader(f))[1:]
    rows,x,y,names=read(d,'test')
    confirm(dev+rows)
    assert names==meta['feature_names'] and max(int(r[4]) for r in dev)<min(r[4] for r in rows)
    scores=model.predict_proba(x)[:,1]
    table(out/'test.csv',rows,scores)
    report=dict(model_id=meta['model_id'],dates=period(rows),overlap=0,metrics=metrics(y,scores),by_group={},
        freeze_sha256=digest(out/'freeze.json'),test_sha256=digest(out/'test.csv'))
    for typ in TYPES:
        ix=[i for i,r in enumerate(rows) if r[2]==typ]
        report['by_group'][typ]=metrics(y[ix],scores[ix])
    save(out/'evaluation.json',report);print(json.dumps(report,indent=2))
if __name__=='__main__':
    {'fit':fit,'evaluate':test}[sys.argv[1]](Path(sys.argv[2]),Path(sys.argv[3]))
