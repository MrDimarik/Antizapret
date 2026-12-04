#!/usr/bin/env python3

import argparse
import base64
import binascii
from ipaddress import IPv4Interface
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile


def write_file(path, contents, mode):
    with NamedTemporaryFile('w', dir=path.parent, delete=False) as temporary:
        name = Path(temporary.name)
        try:
            temporary.write(contents)
            temporary.close()
            os.chmod(name, mode)
            name.replace(path)
        finally:
            name.unlink(missing_ok=True)


def read_config(path):
    fields = {
        'Interface': {'PrivateKey', 'Address', 'MTU', 'DNS', 'Table'},
        'Peer': {'PublicKey', 'PresharedKey', 'AllowedIPs', 'Endpoint', 'PersistentKeepalive'},
    }
    config = {}
    section = None
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
            if section not in fields or section in config:
                raise ValueError('Expected one [Interface] and one [Peer]')
            config[section] = {}
            continue
        key, separator, value = line.partition('=')
        key = key.strip()
        if not separator or section is None or key not in fields[section] or key in config[section]:
            raise ValueError('Unsupported or repeated configuration field')
        config[section][key] = value.strip()

    interface, peer = config['Interface'], config['Peer']
    for section, key in ((interface, 'PrivateKey'), (peer, 'PublicKey'), (peer, 'PresharedKey')):
        if key == 'PresharedKey' and key not in section:
            continue
        if len(base64.b64decode(section[key], validate=True)) != 32:
            raise ValueError('Invalid WireGuard key')
    try:
        address = IPv4Interface(interface['Address'])
    except ValueError:
        raise ValueError('Expected one IPv4 tunnel address') from None
    if address.network.prefixlen != 32:
        raise ValueError('Expected a /32 tunnel address')
    if peer['AllowedIPs'] != '0.0.0.0/0':
        raise ValueError('The peer must allow 0.0.0.0/0')
    host, _, port = peer['Endpoint'].rpartition(':')
    if not host or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError('Expected a WireGuard endpoint with a port')
    if 'MTU' in interface and (not interface['MTU'].isdecimal() or not 576 <= int(interface['MTU']) <= 65535):
        raise ValueError('Invalid WireGuard MTU')
    keepalive = peer.setdefault('PersistentKeepalive', '25')
    if not keepalive.isdecimal() or not 0 <= int(keepalive) <= 65535:
        raise ValueError('Invalid WireGuard keepalive')

    interface.pop('DNS', None)
    interface['Table'] = 'off'
    contents = '\n\n'.join(
        '\n'.join([f'[{name}]', *(f'{key} = {value}' for key, value in values.items())])
        for name, values in (('Interface', interface), ('Peer', peer))
    )
    return address.ip, contents + '\n', interface['PrivateKey']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Install an IPv4 WireGuard upstream profile')
    parser.add_argument('--check', action='store_true', help='Validate the profile without installing it')
    parser.add_argument('--transport', type=Path, help='Use a separate WireGuard profile for the first hop')
    parser.add_argument('profile', type=Path)
    args = parser.parse_args()
    try:
        address, contents, private_key = read_config(args.profile)
        transport = None
        if args.transport:
            _, transport, transport_key = read_config(args.transport)
            if transport_key == private_key:
                raise ValueError('The upstream and transport profiles must use different private keys')
        if not args.check:
            transport_path = Path('/etc/wireguard/az-wg-hop.conf')
            write_file(Path('/etc/wireguard/az-upstream.conf'), contents, 0o600)
            write_file(Path('/etc/antizapret-upstream.env'), f'ANTIZAPRET_UPSTREAM_ADDRESS={address}\n', 0o644)
            if transport:
                write_file(transport_path, transport, 0o600)
            else:
                transport_path.unlink(missing_ok=True)
    except KeyError:
        sys.exit('The WireGuard profile is missing a required field')
    except (ValueError, binascii.Error) as error:
        sys.exit(f'Invalid upstream profile: {error}')
    except OSError:
        sys.exit('Could not read the profile or install the upstream configuration')
