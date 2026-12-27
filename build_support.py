"""Local build paths and Rust release flags. No system settings are changed."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
_local_path = ROOT / '.cache-path.local'
_default = Path(os.environ['LOCALAPPDATA']) / 'PSVPN-Build'
CACHE = Path(os.environ.get('PSVPN_CACHE') or (
    _local_path.read_text(encoding='utf-8-sig').strip() if _local_path.exists() else _default))
if not CACHE.is_absolute():
    raise ValueError('Use an absolute PSVPN_CACHE path')
TEMP = CACHE / 'tmp'
TEMP.mkdir(parents=True, exist_ok=True)
os.environ.update(TEMP=str(TEMP), TMP=str(TEMP))


def cargo_env():
    home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
    flags = ['-Ctarget-feature=+crt-static', '-Cstrip=debuginfo',
             f'--remap-path-prefix={home}=cargo', f'--remap-path-prefix={ROOT}=psvpn',
             f'--remap-path-prefix={CACHE}=build']
    return dict(os.environ, CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags),
                CARGO_TARGET_DIR=str(CACHE / 'target'), LIBPCAP_VER='1.10.6',
                LIB=str(CACHE / 'npcap-sdk-1.13') + os.pathsep + os.getenv('LIB', ''),
                PATH=str(Path(os.environ['SystemRoot']) / 'System32/Npcap') + os.pathsep + os.environ['PATH'])


if __name__ == '__main__':
    if sys.argv[1:] not in (['engine'], ['test']):
        raise SystemExit('Usage: python -B build_support.py engine|test')
    command = 'test' if sys.argv[1] == 'test' else 'build'
    subprocess.run(['cargo', command, '--release', '--locked', '--manifest-path',
                    'engine/Cargo.toml', '--message-format', 'short'], cwd=ROOT, env=cargo_env(), check=True)
