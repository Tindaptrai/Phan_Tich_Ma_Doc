"""Install only the new release module after verifying a trusted kit and core hashes."""

import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def install(project, kit, manifest_sha256):
    project, kit = Path(project).resolve(strict=True), Path(kit).resolve(strict=True)
    raw = (kit / 'FILE_MANIFEST.json').read_bytes()
    if digest(raw) != manifest_sha256:
        raise ValueError('Release kit manifest differs')
    manifest = json.loads(raw)
    verified = {}
    for item in manifest['files']:
        name = item['path']
        p = PurePosixPath(name)
        if not name or p.is_absolute() or '..' in p.parts or ':' in name or '\\' in name or name in verified:
            raise ValueError('Unsafe or duplicate kit member')
        source = kit / name
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Redirected or non-regular kit member')
        content = source.read_bytes()
        if len(content) != item['size'] or digest(content) != item['sha256']:
            raise ValueError('Kit member checksum differs: ' + name)
        verified[name] = content
    module_root = project / 'src/agent_rf'
    if module_root.resolve(strict=True) != module_root:
        raise ValueError('Redirected module root')
    for name, expected in manifest['existing_module_hashes'].items():
        if Path(name).name != name or not name.endswith('.py'):
            raise ValueError('Invalid module name')
        source = module_root / name
        if source.resolve(strict=True) != source or digest(source.read_bytes()) != expected:
            raise ValueError('Existing module changed; preserved: ' + name)
    target = module_root / 'candidate_evaluation.py'
    payload = verified['payload/candidate_evaluation.py']
    compile(payload, str(target), 'exec')
    if target.is_symlink() or target.resolve() != target:
        raise ValueError('Redirected release module')
    if target.exists():
        if target.read_bytes() != payload:
            raise ValueError('Unknown local release-module edit; preserved')
        status = 'already_applied'
    else:
        with tempfile.NamedTemporaryFile(prefix='.candidate-release-', suffix='.tmp', dir=module_root, delete=False) as stream:
            staged = Path(stream.name)
            try:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException:
                stream.close()
                staged.unlink(missing_ok=True)
                raise
        try:
            if staged.read_bytes() != payload:
                raise ValueError('Staged module verification failed')
            os.link(staged, target)  # Atomic, exclusive publication on the same volume.
        finally:
            staged.unlink(missing_ok=True)
        status = 'applied_new_module'
    if target.read_bytes() != payload:
        raise ValueError('Installed module verification failed')
    return {'status': status, 'module': str(target), 'sha256': digest(payload),
            'existing_modules_modified': 0, 'held_out_sources_opened': 0}


if __name__ == '__main__':
    print(json.dumps(install(*sys.argv[1:]), indent=2))
