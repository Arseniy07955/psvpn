"""Fetch pinned dependencies. The Npcap SDK contains link libraries, not a driver."""
import argparse
import hashlib
import io
from pathlib import Path
import urllib.request
import zipfile

from build_support import ROOT, CACHE


def archive(url, sha, name=None, limit=32 * 1024 * 1024):
    cached = CACHE / (name or url.rsplit('/', 1)[-1])
    if cached.is_file():
        data = cached.read_bytes()
        if hashlib.sha256(data).hexdigest() == sha:
            return data
    with urllib.request.urlopen(url, timeout=60) as request:
        data = request.read(limit)
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError('Unexpected file digest: ' + url)
    cached.write_bytes(data)
    return data


def unpack(url, sha, members):
    data = archive(url, sha)
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        for member, path in members.items():
            path.parent.mkdir(exist_ok=True, parents=True)
            body = bundle.read(member)
            if path.is_file() and path.read_bytes() == body:
                continue
            if path.exists():
                raise FileExistsError('Different file exists: ' + str(path))
            with path.open('xb') as output:
                output.write(body)
    print('Verified:', url)


def nsis():
    data = archive('https://downloads.sourceforge.net/project/nsis/NSIS%203/3.13/nsis-3.13.zip',
                   'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            if not name.startswith('nsis-3.13/') or '..' in Path(name).parts:
                raise ValueError('Unexpected NSIS archive layout')
        # An independently running NSIS test can have the compiler locked on Windows.
        # Verify existing files and avoid overwriting an identical installation.
        for member in z.infolist():
            if member.is_dir():
                continue
            path = CACHE / member.filename
            if path.is_file() and path.read_bytes() == z.read(member):
                continue
            z.extract(member, CACHE)
    print('Verified: NSIS 3.13')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--installer', action='store_true', help='also prepare the NSIS compiler')
    args = parser.parse_args()
    if args.installer:
        nsis()
    unpack('https://npcap.com/dist/npcap-sdk-1.13.zip',
           'dad1f2bf1b02b787be08ca4862f99e39a876c1f274bac4ac0cedc9bbc58f94fd',
           {'Lib/x64/' + name: CACHE / 'npcap-sdk-1.13' / name for name in ('Packet.lib', 'wpcap.lib')})
    unpack('https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip',
           '911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d',
           {'xray.exe': ROOT / 'vendor/xray/xray.exe'})
