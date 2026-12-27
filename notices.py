"""Collect notices and corresponding source from the exact release dependencies."""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import urllib.request
import zipfile

from build_support import CACHE, ROOT, cargo_env
from prepare import archive


def sha(data):
    return hashlib.sha256(data).hexdigest()


def notice(name):
    return name.split('/')[-1].upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'COPYRIGHT', 'NOTICE', 'PATENTS'))


def write_notices(path, records):
    with path.open('w', encoding='utf-8-sig', newline='\n') as out:
        for title, files in records:
            if not files:
                raise ValueError('Missing license: ' + title)
            out.write('\n' + '=' * 72 + '\n' + title + '\n')
            for name, data in sorted(files.items()):
                out.write('\n--- ' + name + ' ---\n' + data.decode('utf-8-sig') + '\n')


def rust_sources(source, folder):
    env = cargo_env()
    cmd = ['cargo', 'metadata', '--locked', '--offline', '--format-version=1', '--filter-platform',
           'x86_64-pc-windows-msvc', '--manifest-path']
    packages, checksums = {}, {}
    for crate in ('engine', 'client'):
        meta = subprocess.check_output([*cmd, f'{crate}/Cargo.toml'], cwd=ROOT, env=env)
        packages.update({p['id']: p for p in json.loads(meta)['packages']})
        lock = tomllib.loads((ROOT / crate / 'Cargo.lock').read_text('utf-8'))['package']
        checksums.update({(p['name'], p['version']): p['checksum'] for p in lock if 'checksum' in p})
    records = []
    licenses = {}
    for pkg in packages.values():
        if not pkg['source']:
            continue
        name, version = pkg['name'], pkg['version']
        ident = name + '-' + version
        directory = Path(pkg['manifest_path']).parent
        if name == 'netifs':
            rev = pkg['source'].split('#')[1]
            data = subprocess.check_output(['git', '-C', directory.parent, 'archive', '--format=zip', rev])
            source.writestr('third-party/netifs-' + rev + '.zip', data, compress_type=zipfile.ZIP_STORED)
            with zipfile.ZipFile(io.BytesIO(data)) as bundle:
                files = {'LICENSE': bundle.read('LICENSE')}
        else:
            # registry/src/<index>/<package> and registry/cache/<index>/<package>.crate
            data = (directory.parents[2] / 'cache' / directory.parent.name / (ident + '.crate')).read_bytes()
            if sha(data) != checksums[name, version]:
                raise ValueError('Crate does not match Cargo.lock: ' + ident)
            source.writestr('third-party/crates/' + ident + '.crate', data, compress_type=zipfile.ZIP_STORED)
            with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
                files = {m.name.split('/', 1)[1]: tar.extractfile(m).read() for m in tar
                         if m.isfile() and m.name.count('/') == 1 and notice(m.name)}
        licenses[ident] = files
        records.append((ident + ' · ' + pkg['license'], files))
    # This architecture-specific archive omits the notices shipped with windows-sys.
    if licenses.get('windows_x86_64_msvc-0.36.1') == {}:
        licenses['windows_x86_64_msvc-0.36.1'].update(licenses['windows-sys-0.36.1'])
    write_notices(folder / 'Rust.txt', records)
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], encoding='utf-8').strip())
    (folder / 'Rust-stdlib.html').write_bytes((sysroot / 'share/doc/rust/COPYRIGHT-library.html').read_bytes())
    print('Verified Rust dependencies:', len(records))


def go_module(name, version, checksum):
    cache = CACHE / 'go-licenses'
    cache.mkdir(exist_ok=True)
    file = cache / (sha(checksum.encode()) + '.zip')
    escaped = re.sub('[A-Z]', lambda m: '!' + m[0].lower(), name)
    url = 'https://proxy.golang.org/' + escaped + '/@v/' + version + '.zip'
    if file.exists():
        data = file.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read(64 * 1024 * 1024)
    # Go's h1 sum covers the sorted file names and contents inside the ZIP.
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        digest = hashlib.sha256()
        for key in sorted(z.namelist()):
            digest.update((sha(z.read(key)) + '  ' + key + '\n').encode())
        if 'h1:' + base64.b64encode(digest.digest()).decode() != checksum:
            raise ValueError('Go module does not match go.sum: ' + name)
        files = {key: z.read(key) for key in z.namelist() if notice(key)}
    if not file.exists():
        file.write_bytes(data)
    return files, data, url


def xray_sources(source, folder):
    data = archive('https://codeload.github.com/XTLS/Xray-core/zip/refs/tags/v26.12.22',
                   'ed66ad438203b5a7b06e0b307b0edf273bef25c46e3e135c9459ce0accf81727', 'Xray-core-v26.12.22.zip')
    source.writestr('third-party/Xray-core-v26.12.22.zip', data, compress_type=zipfile.ZIP_STORED)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        sums = set(z.read('Xray-core-26.12.22/go.sum').splitlines())
        records = [('Xray-core v26.12.22', {key: z.read(key) for key in z.namelist() if notice(key)})]
    go = 'https://raw.githubusercontent.com/golang/go/go1.27.5/'
    records.append(('Go 1.27.5', {
        'LICENSE': archive(go + 'LICENSE', '911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad', 'go-LICENSE'),
        'PATENTS': archive(go + 'PATENTS', '96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc', 'go-PATENTS')}))
    binary = (ROOT / 'vendor/xray/xray.exe').read_bytes()
    modules = set(re.findall(rb'dep\t([A-Za-z0-9_./-]+)\t(v[^\t\n ]{1,90})\t(h1:[^\t\n]+)', binary))
    if len(modules) != 44:
        raise ValueError('Unexpected Xray module list')
    for row in sorted(modules):
        if b' '.join(row) not in sums:
            raise ValueError('Xray dependencies differ from go.sum')
        name, version, checksum = [s.decode('ascii') for s in row]
        files, data, url = go_module(name, version, checksum)
        records.append((name + ' ' + version + '\n' + url, files))
        if name in ('github.com/juju/ratelimit', 'github.com/xtls/reality', 'layeh.com/gopher-luar'):
            source.writestr('third-party/' + name.rsplit('/', 1)[1] + '-' + version + '.zip', data,
                            compress_type=zipfile.ZIP_STORED)
    write_notices(folder / 'Xray.txt', records)
    print('Verified Xray Go modules:', len(modules))


def collect(source, folder):
    folder.mkdir()
    rust_sources(source, folder)
    xray_sources(source, folder)
    (folder / 'NSIS.txt').write_bytes((CACHE / 'nsis-3.13/COPYING').read_bytes())
    (folder / 'Npcap-Third-Party.pdf').write_bytes(archive(
        'https://raw.githubusercontent.com/nmap/npcap/master/docs/Npcap-Third-Party-Open-Source.pdf',
        'bba92070b3f0d4e5faa5b628bf3b1e895b6d586a67eb5cb76d6f9e2340241ab9'))
