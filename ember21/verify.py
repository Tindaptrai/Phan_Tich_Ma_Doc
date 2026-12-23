"""Independent metric and serialization checks, and an optional offline replay from numeric features."""
import csv, json, sys, hashlib, io
from pathlib import Path
import numpy as np
import joblib
from sklearn.metrics import f1_score, accuracy_score, precision_score, recall_score, confusion_matrix
from sklearn.ensemble import RandomForestClassifier
from train import read, ROOT
from agent_rf_desktop.ember_runtime import load_pair
from collections import Counter

def rows(path):
    with path.open(encoding='utf-8') as f:return list(csv.DictReader(f))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def require(condition,msg):
    if not condition:raise ValueError(msg)
def main():
    base=ROOT/'ember_model'
    bundle=load_pair(base/'forest.joblib',base/'freeze.json')
    meta=bundle['metadata']
    report=json.loads((base/'evaluation.json').read_text())
    require(sha(base/'freeze.json')==report['freeze_sha256'],'metadata')
    require(sha(base/'development.csv')==meta['development_sha256'],'dev')
    require(sha(base/'test.csv')==report['test_sha256'],'test')
    dev=rows(base/'development.csv');test=rows(base/'test.csv')
    require(len(set(r['sha256'] for r in dev+test))==len(dev+test)==24000,'overlap')
    parts={k:[r for r in dev+test if r['role']==k] for k in ['fit','val','test']}
    require([len(l) for l in parts.values()]==[18000,2000,4000],'inconsistent split counts')
    for a,b in [('fit','val'),('val','test')]:
        require(max(int(r['first_submission_date']) for r in parts[a]) < min(int(r['first_submission_date']) for r in parts[b]),'time ordering')
    path=base/'vectors.npz'
    if '--pack' in sys.argv:
        source=Path(sys.argv[sys.argv.index('--pack')+1])
        values={}
        for k,part in parts.items():
            raw,X,y,names=read(source,k)
            require(names==meta['feature_names'] and [r[0] for r in raw]==[r['sha256'] for r in part],'schema / order')
            require(y.tolist()==[int(r['label']) for r in part],'labels')
            values[k]=X
        if path.exists():raise FileExistsError(path)
        np.savez_compressed(path,**values)
    require(sha(path)=="3a2921bc4bf18f7ddd8f79ce2d81f5b6bec33fa9b01d42119bc4f276f85345d4","vector pin")
    with np.load(path,allow_pickle=False) as archive:
        X={k:archive[k] for k in parts}
    for k,x in X.items():
        require(x.shape==(len(parts[k]),len(meta['feature_names'])) and np.isfinite(x).all(),'invalid vector matrix')
    vec={k:set(map(bytes,x)) for k,x in X.items()}
    prior=vec['fit']|vec['val']
    overlaps=len(prior & vec['test'])
    print('Distinct exact feature rows shared across development and test:',overlaps)
    print('Test rows with feature vectors seen earlier:',sum(bytes(x) in prior for x in X['test']))
    model=bundle['estimator']
    if '--refit' in sys.argv:
        model=RandomForestClassifier(**meta['config'],n_jobs=4,random_state=meta['seed']).fit(X['fit'],[int(r['label']) for r in parts['fit']])
        model.n_jobs=1
    for k in ['val','test']:
        saved=rows(base/'validation.csv') if k=='val' else test
        require([r['sha256'] for r in saved]==[r['sha256'] for r in parts[k]],'misordered scores')
        scores=model.predict_proba(X[k])[:,1]
        require(np.allclose(scores,[float(r['score']) for r in saved],atol=1e-12,rtol=0),'score replay')
        y=[int(r['label']) for r in saved];pred=(scores>=.5).astype(int)
        require(pred.tolist()==[int(r['prediction']) for r in saved],'prediction replay')
        print(k,'replayed',len(y),'F1',f1_score(y,pred),'confusion matrix',confusion_matrix(y,pred).tolist())
        if k=='test':
            for field,fn in [('precision',precision_score),('recall',recall_score),('f1',f1_score),('accuracy',accuracy_score)]:
                require(abs(fn(y,pred)-report['metrics'][field])<1e-12,field)
            prior=vec['fit']|vec['val']
            keep=[i for i,row in enumerate(X[k]) if bytes(row) not in prior]
            print('Sensitivity excluding identical vectors:',len(keep),f1_score(np.array(y)[keep],pred[keep]))
    print('Verified',meta['model_id'],'using',sha(path))
if __name__=='__main__':main()
