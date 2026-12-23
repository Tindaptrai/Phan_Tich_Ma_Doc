"""Independent AgentRF 2.1 release. Uses the existing local CPU lab kit if present."""
import argparse, hashlib, json, os, sys, tempfile, struct
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/n) for n in ('src','desktop_app','scripts')]
from agent_rf import candidate_evaluation as api
from agent_rf.cli import _synthetic_pe
from agent_rf_desktop import service
from agent_rf_desktop.ember_runtime import verified, PINS, verify_files
from portable_tools import resolve_tools

LAB=Path(r'C:\Lab\AgentRF\ollama-cpu-kit-9af854af141e4f028cb54e658e4142d7')
BASE=ROOT/'ember_model'
def fixture():
    # Data-only PE fixture, no executable section, no entry point. Windows CUI header.
    raw=bytearray(_synthetic_pe())
    struct.pack_into('<H',raw,0x96,0x102)
    struct.pack_into('<H',raw,0x98+68,3)
    return bytes(raw)
def write_locked(path,raw):
    if not path.exists():
        with path.open('xb') as f:f.write(raw)
    if path.is_symlink() or path.read_bytes()!=raw:raise ValueError('Stale release file: '+str(path))
def encode(obj):
    return json.dumps(obj,sort_keys=True,indent=2).encode()
def build(home,download=False):
    config=json.loads(verified(ROOT/'config/agent.ollama.schema.cpu.example.json',PINS['config']))
    missing=resolve_tools(config['tools'],download=download)
    if missing:
        print('RF OK without external tools. Missing: '+', '.join(missing),flush=True)
    key='lab' if LAB.is_dir() else 'portable'
    helper=ROOT/'scripts'/('prepare_lab21.ps1' if key=='lab' else 'prepare_portable_ollama.ps1')
    verified(helper,PINS[key])
    state={'package_code':api._package_code(),'runtime_versions':api._runtime_versions(),'status':'frozen_ember21'}
    ident=hashlib.sha256(encode([state,config,str(ROOT),PINS])).hexdigest()[:24]
    release=home/'releases'/ident
    release.mkdir(parents=True,exist_ok=True)
    paths={'model':BASE/'forest.joblib','metadata':BASE/'freeze.json','development':BASE/'development.csv',
           'test':BASE/'test.csv','config':release/'config.json'}
    write_locked(paths['config'],encode(config))
    state['files']=api._snapshot_files(paths)
    verify_files(state['files'])
    dest=release/'release_ember21.json'
    write_locked(dest,encode(state))
    return service.AppSettings(dest,api._digest(dest),home/'runs',helper,PINS[key],service.PORTABLE_CPU)

def smoke(settings,agent=False):
    from dataclasses import replace
    with tempfile.TemporaryDirectory() as tmp:
        sample=Path(tmp)/'demo_static.exe'
        sample.write_bytes(fixture())
        r=service.analyze_file(sample,settings if agent else replace(settings,runs_root=Path(tmp)/'runs'),mode='agent' if agent else 'rf')
        print(json.dumps({'status':r['status'],'errors':r['errors'],'prediction':r['prediction'],
              'workflow':r['agent_policy']['core_workflow_status'],'claims':len(r['claims']),
              'observations':[(o['tool'],o['status']) for o in r['observations']],
              'reports':r['report_dir'] if agent else 'temporary'},ensure_ascii=False,indent=2),flush=True)
        if r['errors'] or not r['prediction'] or r['prediction']['feature_count']!=355:
            raise ValueError('Check failed. Inspect the diagnostics above.')
        if agent and (r['agent_policy']['core_workflow_status']!='completed' or not r['claims']):
            raise ValueError('Missing tool cycle or claims')
        return r
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--agent',action='store_true',help='Fetch missing analyzers on a clean preparation VM')
    parser.add_argument('--check-agent',action='store_true',help='Run live local CPU analysis on a generated data-only PE')
    args=parser.parse_args()
    settings=build(Path(os.environ['LOCALAPPDATA'])/'AgentRF'/'EMBER21',args.agent)
    if args.check_agent or args.check:
        smoke(settings,args.check_agent)
        return
    import tkinter as tk
    from agent_rf_desktop.gui import DesktopApp
    window=tk.Tk()
    DesktopApp(window,settings,session_check=service.check_startup_session)
    window.mainloop()
if __name__=='__main__':main()
