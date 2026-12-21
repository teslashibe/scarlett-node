#!/usr/bin/env python3
"""Explicit maintainer-only provenance refresh against the pinned upstream checkout."""
import difflib
import hashlib
import json
import pathlib
import subprocess
import sys
root = pathlib.Path(__file__).resolve().parents[1]
snapshot = root / 'third_party/social-login'
upstream = pathlib.Path(sys.argv[1]).resolve()
metadata = json.loads((snapshot / 'UPSTREAM.json').read_text())
revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=upstream, text=True).strip()
if revision != metadata['revision']:
    raise SystemExit('Upstream checkout does not match pinned revision')
patch = []
for file in sorted(snapshot.rglob('*')):
    if 'node_modules' in file.parts or not file.is_file():
        continue
    filename = file.relative_to(snapshot).as_posix()
    if filename in ('PATCHED.json', 'patches/interactive-x.patch'):
        continue
    local = file.read_bytes()
    original_path = upstream / filename
    if original_path.exists():
        original = original_path.read_bytes()
        expected = metadata['original_sha256'].get(filename)
        if expected is not None and hashlib.sha256(original).hexdigest() != expected:
            raise SystemExit(f'Upstream checkout bytes differ: {filename}')
        if original == local:
            continue
        patch.extend(difflib.unified_diff(original.decode().splitlines(True), local.decode().splitlines(True), fromfile='a/' + filename, tofile='b/' + filename))
    else:
        patch.extend(difflib.unified_diff([], local.decode().splitlines(True), fromfile='/dev/null', tofile='b/' + filename))
(snapshot / 'patches').mkdir(exist_ok=True)
(snapshot / 'patches/interactive-x.patch').write_text(''.join(patch))
hashes = {}
for file in sorted(snapshot.rglob('*')):
    if 'node_modules' in file.parts or not file.is_file() or file.name == 'PATCHED.json':
        continue
    hashes[file.relative_to(snapshot).as_posix()] = hashlib.sha256(file.read_bytes()).hexdigest()
(snapshot / 'PATCHED.json').write_text(json.dumps({'upstream_revision': revision, 'sha256': hashes}, indent=2) + '\n')
