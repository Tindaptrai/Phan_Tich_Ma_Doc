"""Desktop inference for the pinned EMBER21 release. Never load caller-provided pickle data."""
from __future__ import annotations
import csv
import io
import json
import sys
from hashlib import sha256
from pathlib import Path
import joblib
from sklearn.ensemble import RandomForestClassifier
from agent_rf import candidate_evaluation as api
from agent_rf.features import MAX_FILE_BYTES
from . import ember_features as enc
from .ember_pins import PINS
from .rf_explanation import _explain_paths

def verified(path, pin):
    if not path.is_file() or path.is_symlink():raise ValueError('Missing regular file '+path.name)
    raw=path.read_bytes()
    if sha256(raw).hexdigest()!=pin:raise ValueError('SHA-256 mismatch: '+path.name)
    return raw

def load_pair(model,metadata):
    m=json.loads(verified(metadata,PINS['metadata']))
    if (m['schema_version']!=enc.SCHEMA or m['domain']!=enc.DOMAIN or m['threshold']!=0.5
            or m['encoder_sha256']!=api._digest(Path(enc.__file__)) or m['sha256']!=PINS['model']):
        raise ValueError('EMBER feature contract mismatch')
    live=api._runtime_versions()
    if sys.version_info[:2]!=(3,12) or any(live.get(k)!=m['versions'][k] for k in ['pefile','numpy','joblib']) or live['scikit_learn']!=m['versions']['sklearn']:
        raise ValueError('Use Python 3.12 and the v2.1 requirements.lock')
    estimator=joblib.load(io.BytesIO(verified(model,PINS['model'])))
    if (type(estimator) is not RandomForestClassifier or list(estimator.classes_)!=[0,1]
            or estimator.n_features_in_!=len(m['feature_names']) or len(estimator.estimators_)!=m['config']['n_estimators']):
        raise ValueError('Invalid forest')
    return {'estimator':estimator,'metadata':m}

def verify_files(files):
    if set(files)!={'metadata','model','development','test','config'}:
        raise ValueError('Unexpected release inputs')
    for key,item in files.items():
        if key!='config' and item['sha256']!=PINS[key]:
            raise ValueError('Version mismatch: '+key)
        api._check_digest(Path(item['path']),item['sha256'],key)

def load_release(settings):
    record=json.loads(verified(settings.release_record,settings.release_sha256))
    if record['status']!='frozen_ember21':raise ValueError('Unexpected release')
    verify_files(record['files'])
    if record['package_code']!=api._package_code() or record['runtime_versions']!=api._runtime_versions():
        raise ValueError('Changed implementation or runtime')
    paths={k:Path(v['path']) for k,v in record['files'].items()}
    pack=load_pair(paths['model'],paths['metadata'])
    roles={}
    for key in ('development','test'):
        text=verified(paths[key],PINS[key]).decode('utf-8')
        for row in csv.DictReader(io.StringIO(text)):
            if row['sha256'] in roles:raise ValueError('Repeated digest')
            roles[row['sha256']]={'fit':'dev','val':'validation','test':'test'}[row['role']]
    pack['roles']=roles
    return record,pack

def predict(bundle,snapshot,measured):
    with snapshot.open('rb') as stream:raw=stream.read(MAX_FILE_BYTES+1)
    if len(raw)>MAX_FILE_BYTES or measured.get('status')!='ok' or sha256(raw).hexdigest()!=measured['sha256']:
        raise ValueError('Invalid or changed PE snapshot')
    m=bundle['metadata'];f=enc.vector(enc.read_exe(raw))
    if list(f)!=m['feature_names']:raise ValueError('Inconsistent feature order')
    score=float(bundle['estimator'].predict_proba([list(f.values())])[0,1])
    return (dict(rf_score=score,binary_prediction=int(score>=m['threshold']),model_id=m['model_id'],
                 schema_version=m['schema_version'],domain=m['domain'],status=m['status'],feature_count=len(f)),f)

def explain(bundle,facts,prediction):
    names=list(facts)
    return _explain_paths(bundle['estimator'],list(facts.values()),prediction['rf_score'],
                          group_for=lambda i:names[i].split('.')[0],groups=enc.GROUPS)
