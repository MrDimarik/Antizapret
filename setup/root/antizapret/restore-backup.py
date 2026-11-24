#!/usr/bin/env python3

import argparse
from pathlib import Path, PurePosixPath
import shutil
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory


def destination(name):
    parts = PurePosixPath(name).parts
    if not parts or '..' in parts or parts[0] == '/':
        return None
    if parts[:2] == ('easyrsa3', 'pki') and len(parts) > 2:
        return Path('etc/openvpn', *parts), 0o600
    if len(parts) != 2:
        return None

    directory, filename = parts
    if directory == 'wireguard' and filename in ('antizapret.conf', 'vpn.conf', 'key'):
        return Path('etc/wireguard', filename), 0o600
    if directory == 'config' and filename.endswith('.txt'):
        return Path('root/antizapret/config', filename), 0o644
    if directory == 'knot-resolver' and filename.startswith(('custom', 'renumber')) and filename.endswith('.lua'):
        return Path('etc/knot-resolver', filename), 0o644
    if directory == 'custom' and filename.startswith('custom') and filename.endswith('.sh'):
        return Path('root/antizapret', filename), 0o755
    return None


def save(source, target, mode):
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
        path = Path(temporary.name)
        try:
            shutil.copyfileobj(source, temporary)
            temporary.close()
            path.chmod(mode)
            path.replace(target)
        finally:
            path.unlink(missing_ok=True)


def prepare(source, staging):
    archives = [path for path in source.glob('backup*.tar.gz') if path.is_file() and not path.is_symlink()]
    if archives:
        archive = max(archives, key=lambda path: (path.stat().st_mtime_ns, path.name))
        with tarfile.open(archive, 'r:gz') as bundle:
            for member in bundle:
                target = destination(member.name)
                if target and member.isfile():
                    path, mode = target
                    with bundle.extractfile(member) as data:
                        save(data, staging / path, mode)
        return

    for directory in ('easyrsa3/pki', 'wireguard', 'config', 'knot-resolver', 'custom'):
        folder = source / directory
        if not folder.is_dir() or folder.is_symlink() or folder.parent.is_symlink():
            continue
        for file in folder.rglob('*'):
            target = destination(file.relative_to(source).as_posix())
            if target and file.is_file() and not file.is_symlink():
                path, mode = target
                with file.open('rb') as data:
                    save(data, staging / path, mode)


def install(staging, target):
    pki = Path('etc/openvpn/easyrsa3/pki')
    if (staging / pki).is_dir():
        live = target / pki
        live.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=live.parent) as directory:
            replacement = Path(directory) / 'new'
            previous = Path(directory) / 'previous'
            shutil.copytree(staging / pki, replacement)
            if live.exists():
                live.rename(previous)
            try:
                replacement.rename(live)
            except OSError:
                if previous.exists():
                    previous.rename(live)
                raise

    for file in staging.rglob('*'):
        relative = file.relative_to(staging)
        if file.is_file() and not relative.is_relative_to(pki):
            with file.open('rb') as data:
                save(data, target / relative, file.stat().st_mode & 0o777)


def main():
    parser = argparse.ArgumentParser(description='Restore AntiZapret settings and client keys')
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--optional', action='store_true')
    args = parser.parse_args()

    with TemporaryDirectory() as temp:
        staging = Path(temp)
        prepare(args.source, staging)
        if not any(staging.iterdir()):
            if args.optional:
                return
            parser.exit(8, 'No supported configuration or client files were found in the backup.\n')
        install(staging, args.destination)


if __name__ == '__main__':
    main()
