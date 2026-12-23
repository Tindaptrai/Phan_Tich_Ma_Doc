"""EMBER21 integration checks with no external service or untrusted executables."""
from pathlib import Path
import inspect
import json
import hashlib
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import ember_desktop as cd
from agent_rf.agent import analyze_sample
from agent_rf.features import extract_features
from agent_rf_desktop import ember_features as enc,ember_loop,ember_runtime as runtime
from agent_rf_desktop import service

def test_loop_sync():
    old=inspect.getsource(analyze_sample)
    assert old.replace('tools = StaticTools(', 'tools = EmberTools(').replace('domain: str = "course_lab"', 'domain: str = DOMAIN')==inspect.getsource(ember_loop.analyze_sample)

def test_detect_changes(tmp_path):
    p=tmp_path/'tamper.joblib';p.write_bytes(b'not-a-model')
    with pytest.raises(ValueError,match="SHA-256"):
        runtime.load_pair(p,cd.BASE/'freeze.json')

def test_both_predictors(tmp_path):
    f=tmp_path/'demo.exe';f.write_bytes(cd.fixture())
    settings=cd.build(tmp_path/'test')
    rec,bundle=runtime.load_release(settings)
    assert len(bundle['roles'])==24000
    x=extract_features(f)
    pred,vec=runtime.predict(bundle,f,x)
    assert len(vec)==355
    assert runtime.explain(bundle,vec,pred)['reconstructed_score']==pytest.approx(pred['rf_score'])
    copy=tmp_path/'work';copy.mkdir()
    model,_=service._private_model(rec,copy)
    try:
        assert ember_loop.EmberTools(f,model,enc.DOMAIN).run('predict_rf')['prediction']==pred
    finally:
        for p in model.parent.iterdir():p.chmod(0o600)
    f.write_bytes(cd.fixture()+b'!')
    with pytest.raises(ValueError,match='changed'):runtime.predict(bundle,f,x)

def test_feature_only():
    a=enc.read_exe(cd.fixture())
    out=enc.vector(a)
    a.update(label=1,family='unknown',sha256='test',first_submission_date=12345,week_id=6,source='anything',file_type='test')
    assert enc.vector(a)==out
    assert sum(v for k,v in out.items() if k.startswith('bytes.bin_'))==pytest.approx(1)
    assert out['pe.sections']==1 and out['sections.rdata_size']==512
    assert out['pe.magic']==267
    assert out['strings.count']>0

def test_reject_dll_and_non_exe(tmp_path):
    b=bytearray(cd.fixture());b[0x97]|=0x20
    with pytest.raises(ValueError):enc.read_exe(bytes(b))
    with pytest.raises(ValueError):enc.read_exe(b'not a PE')

def test_desktop_fast_path(tmp_path):
    settings=cd.build(tmp_path/'state')
    r=cd.smoke(settings)
    assert r['prediction']['domain']==enc.DOMAIN
    assert len(r['ember_features'])==355 and len(r['features'])==21
    assert r['agent_policy']['core_workflow_status']=='not_run'

def test_gui_ember(tmp_path):
    import tkinter as tk
    from agent_rf_desktop.gui import DesktopApp
    window=tk.Tk()
    window.withdraw()
    try:
        app=DesktopApp(window,cd.build(tmp_path/'state'))
        assert 'v2.1' in window.title() and app.ember21
    finally:window.destroy()
