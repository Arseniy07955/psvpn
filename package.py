"""Build and smoke-test the Windows installer, portable ZIP and corresponding source."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import zipfile

from build_support import ROOT, TEMP, CACHE
from build_client import OUT, build as build_client
from notices import collect, sha
from prepare import nsis

VERSION = tomllib.loads((ROOT / 'client/Cargo.toml').read_text('utf-8'))['package']['version']
SETUP, PORTABLE, SOURCE = 'PSVPN-Setup.exe', 'PSVPN-win-x64.zip', 'PSVPN-source.zip'
DOCS = ('README.md', 'LICENSE', 'THIRD-PARTY.md', 'vendor/xray/LICENSE', 'vendor/xray/README.md')
FILES = (*DOCS, 'PSVPN.exe', 'vendor/xray/xray.exe',
         'vendor/psvpn-engine/psvpn-engine.exe', 'vendor/psvpn-engine/LICENSE')
NOTICES = ('Rust.txt', 'Rust-stdlib.html', 'Xray.txt', 'NSIS.txt', 'Npcap-Third-Party.pdf')
PAYLOAD = (*FILES, SOURCE, *('licenses/' + name for name in NOTICES))

# No globbing of the working tree: local settings, generated files and profiles stay private.
SOURCES = (*DOCS, *'''
.gitattributes .gitignore psvpn.ico psvpn.manifest
build.cmd build-env.cmd build-engine.cmd build_client.py
prepare.py build_support.py notices.py package.py setup.nsi
client/Cargo.toml client/Cargo.lock client/build.rs
client/src/main.rs client/src/driver.rs client/src/gateway.rs client/src/profiles.rs client/src/store.rs client/src/ui.rs client/src/updater.rs
client/src/gateway/epic.rs client/src/gateway/lan.rs client/src/gateway/pmtu.rs client/src/gateway/process.rs client/src/gateway/relay.rs client/src/gateway/stun.rs
client/src/gateway/zapret.rs client/src/gateway/zapret/bridge.rs client/src/gateway/zapret/bundle.rs
client/src/gateway/zapret/ports.rs client/src/gateway/zapret/probes.rs client/src/gateway/zapret/tune.rs
client/src/store/file.rs client/src/store/subscription.rs client/src/store/tests.rs client/src/store/winhttp.rs
client/src/profiles/document.rs client/src/profiles/import.rs client/src/profiles/link.rs client/src/profiles/outbound.rs
client/src/profiles/tests.rs client/src/profiles/transport.rs
client/src/ui/layout.rs client/src/ui/library.rs client/src/ui/native.rs client/src/ui/native/home.rs client/src/ui/native/tool.rs client/src/ui/native/transition.rs client/src/ui/worker.rs
stats.rs engine/Cargo.lock engine/Cargo.toml engine/LICENSE engine/README.md
'''.split(), *('engine/src/' + name for name in '''
lib.rs main.rs metrics.rs udp_tests.rs packet/layer/arp.rs packet/layer/ethernet.rs packet/layer/icmpv4.rs
packet/layer/ipv4.rs packet/layer/mod.rs packet/layer/tcp.rs packet/layer/udp.rs packet/mod.rs
pcap/mod.rs pcap/windows.rs proxy/console_dns.rs proxy/console_dns/tests.rs proxy/mod.rs
proxy/socks/mod.rs tcp/cache/mod.rs tcp/mod.rs
'''.split()))


def project_file(name):
    path = (OUT if name.endswith('.exe') or name.startswith('vendor/psvpn-engine/') else ROOT) / name
    if path.resolve() != path or not path.is_file():
        raise ValueError('Missing or redirected file: ' + name)
    data = path.read_bytes()
    # Reject local build paths both in resources and in native executable strings.
    for directory in (ROOT, CACHE, Path.home()):
        for encoding in ('utf-8', 'utf-16le'):
            if str(directory).encode(encoding) in data:
                raise ValueError('Local build path in ' + name)
    return data


def verify_inputs():
    for name, source in [('vendor/xray/xray.exe', 'client/src/gateway/process.rs'),
                         ('vendor/psvpn-engine/psvpn-engine.exe', OUT / 'vendor/psvpn-engine/engine.sha256')]:
        digest = sha(project_file(name)).upper()
        if digest not in (ROOT / source).read_text('utf-8'):
            raise ValueError('Unexpected executable: ' + name)
    if project_file('engine/LICENSE') != project_file('vendor/psvpn-engine/LICENSE'):
        raise ValueError('Missing engine license')
    if f'version="{VERSION}.0"' not in (ROOT / 'psvpn.manifest').read_text('utf-8'):
        raise ValueError('Inconsistent version')


def make_source(stage):
    with zipfile.ZipFile(stage / SOURCE, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        for name in SOURCES:
            z.writestr(name, project_file(name))
        collect(z, stage / 'licenses')
    with zipfile.ZipFile(stage / SOURCE) as z:
        if z.testzip() or set(n for n in z.namelist() if not n.startswith('third-party/')) != set(SOURCES):
            raise IOError('Invalid source archive')


def make_installer(stage):
    compiler = [CACHE / 'nsis-3.13/Bin/makensis.exe', '/INPUTCHARSET', 'UTF8', '/V2', '/WX', f'/DSTAGE={stage}']
    install, remove = ['!macro InstallPayload'], ['!macro RemovePayload']
    dirs = set()
    for name in sorted(PAYLOAD):
        path = Path(name)
        directory = '$INSTDIR'
        if path.parent != Path('.'):
            directory += '\\' + str(path.parent)
            dirs.update(str(p) for p in path.parents if p != Path('.'))
        install.extend([f'SetOutPath "{directory}"', f'File "${{STAGE}}\\{path}"'])
        remove.append(f'Delete "$INSTDIR\\{path}"')
    for dirname in sorted(dirs, reverse=True):
        remove.append(f'RMDir "$INSTDIR\\{dirname}"')
    (stage / 'payload.nsh').write_text('\n'.join(install + ['!macroend'] + remove + ['!macroend', '']), 'ascii')
    kb = sum((stage / n).stat().st_size for n in PAYLOAD) // 1024
    subprocess.run([*compiler, f'/DVERSION={VERSION}', f'/DSIZE_KB={kb}', 'setup.nsi'], cwd=ROOT, check=True)


def verify_extract(stage, dest):
    if {p.relative_to(dest).as_posix() for p in dest.rglob('*') if p.is_file()} != set(PAYLOAD):
        raise IOError('Unexpected package contents')
    for name in PAYLOAD:
        if sha((stage / name).read_bytes()) != sha((dest / name).read_bytes()):
            raise IOError('Package file mismatch: ' + name)
    for mode in ('--check-package', '--check-startup'):
        subprocess.run([dest / 'PSVPN.exe', mode], cwd=dest, check=True, timeout=40)


def test_file_errors(dest):
    for name, missing in [('vendor/xray/xray.exe', 23), ('vendor/psvpn-engine/psvpn-engine.exe', 26)]:
        path = dest / name
        original = path.read_bytes()
        try:
            path.unlink()
            for expected in (missing, missing + 1):
                result = subprocess.run([dest / 'PSVPN.exe', '--check-package'], cwd=dest, timeout=20)
                if result.returncode != expected:
                    raise ValueError(f'{name}: expected file error {expected}, got {result.returncode}')
                if expected == missing:
                    path.write_bytes(b'corrupt test file')
        finally:
            path.write_bytes(original)
    print('Verified missing and corrupt file diagnostics')


def build(stage):
    build_client(test=True)
    verify_inputs()
    nsis()
    for name in FILES:
        (stage / name).parent.mkdir(parents=True, exist_ok=True)
        (stage / name).write_bytes(project_file(name))
    make_source(stage)
    with zipfile.ZipFile(stage / PORTABLE, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        for name in PAYLOAD:
            z.write(stage / name, 'PSVPN/' + name, compress_type=zipfile.ZIP_STORED if name == SOURCE else None)
    with zipfile.ZipFile(stage / PORTABLE) as z:
        z.extractall(stage / 'portable')
    verify_extract(stage, stage / 'portable/PSVPN')
    test_file_errors(stage / 'portable/PSVPN')
    print('Verified portable startup')
    make_installer(stage)
    dest = stage / 'Setup test'
    # NSIS requires /D=... last, without quotes even when the path contains spaces.
    subprocess.run(f'"{stage / SETUP}" /S /PORTABLE /D={dest}', cwd=stage, check=True, timeout=90)
    verify_extract(stage, dest)
    print('Verified installer extraction and startup')
    hashes = []
    for name in (SETUP, PORTABLE, SOURCE):
        digest = sha((stage / name).read_bytes())
        shutil.copyfile(stage / name, OUT.parent / name)
        if sha((OUT.parent / name).read_bytes()) != digest:
            raise IOError('Final copy verification failed: ' + name)
        print(name, (OUT.parent / name).stat().st_size, 'bytes, SHA256:', digest)
        hashes.append(digest + '  ' + name)
    (OUT.parent / 'PSVPN.sha256').write_text('\n'.join(hashes) + '\n', encoding='ascii')


if __name__ == '__main__':
    import time
    folder = Path(tempfile.mkdtemp(dir=TEMP))
    try:
        build(folder)
    finally:
        for attempt in range(6):
            try:
                shutil.rmtree(folder)
                break
            except PermissionError:
                if attempt == 5:
                    print('Warning: temp folder still locked:', folder)
                else:
                    time.sleep(0.4)
