"""Build the native Windows client alongside an independent copy of the engine."""
import argparse
import hashlib
import shutil
import subprocess

from build_support import CACHE, ROOT, cargo_env

OUT = ROOT / 'dist/PSVPN'


def build(test):
    env = cargo_env()
    args = ['--release', '--locked', '--manifest-path', 'client/Cargo.toml', '--message-format', 'short']
    if test:
        xray = ROOT / 'vendor/xray/xray.exe'
        digest = hashlib.sha256(xray.read_bytes()).hexdigest().upper()
        if digest not in (ROOT / 'client/src/gateway/process.rs').read_text('utf-8'):
            raise ValueError('Unexpected Xray hash')
        env['PSVPN_TEST_XRAY'] = str(xray)
        subprocess.run(['cargo', 'test', *args], cwd=ROOT, env=env, check=True)
    subprocess.run(['cargo', 'build', *args], cwd=ROOT, env=env, check=True)
    for name in ['xray.exe', 'LICENSE', 'README.md']:
        target = OUT / 'vendor/xray' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        source = ROOT / 'vendor/xray' / name
        # Another running copy can hold a verified component open for reading.
        if not target.is_file() or target.read_bytes() != source.read_bytes():
            shutil.copyfile(source, target)
    exe = OUT / 'PSVPN.exe'
    shutil.copyfile(CACHE / 'target/release/psvpn.exe', exe)
    subprocess.run([exe, '--check-package'], check=True, timeout=30)
    if test:
        subprocess.run([exe, '--check-startup'], check=True, timeout=30)
    print('Built:', exe, exe.stat().st_size, 'bytes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['build', 'test'], nargs='?', default='build')
    build(parser.parse_args().mode == 'test')
