#!/usr/bin/env python3

import gzip
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory


FEED = 'https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz'
CONFIG = Path('/root/antizapret/config/asn-include-aso.txt')
SNAPSHOT = Path('/etc/knot-resolver/antizapret-asn-ranges.txt')
ORGANIZATION_ALIASES = {
    'amazon': ('amazon.com', 'amazon technologies', 'amazon data services', 'amazon web services'),
}


def read_selectors(path):
    if not path.exists():
        return set()
    selectors = set()
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        name = line.partition('#')[0].partition(';')[0].strip().casefold()
        if name:
            selectors.add(name)
    return selectors


def organization_matcher(name):
    if name in ORGANIZATION_ALIASES:
        aliases = '|'.join(re.escape(alias) for alias in ORGANIZATION_ALIASES[name])
        pattern = re.compile(rf'(?<!\w)(?:{aliases})(?!\w)')
        return lambda description: description == name or pattern.search(description)
    pattern = re.compile(rf'(?<!\w){re.escape(name)}(?!\w)')
    return pattern.search


def select_ranges(path, selectors):
    numeric = {}
    organizations = {}
    for selector in selectors:
        match = re.fullmatch(r'(?:as)?([0-9]+)', selector)
        if match:
            number = int(match[1])
            if not 0 < number <= 0xffffffff:
                raise ValueError(f'invalid ASN {selector}')
            numeric.setdefault(number, set()).add(selector)
        else:
            organizations[selector] = organization_matcher(selector)

    matched = set()
    descriptions = {}
    ranges = []
    previous_end = -1
    with gzip.open(path, 'rt', encoding='utf-8') as rows:
        for row in rows:
            first, last, number, _, description = row.rstrip('\n').split('\t', 4)
            first, last, number = int(first), int(last), int(number)
            if not previous_end < first <= last <= 0xffffffff:
                raise ValueError('invalid or overlapping IPv4 ranges in the ASN feed')
            previous_end = last
            if number == 0:
                continue
            if description not in descriptions:
                organization = (description.partition(' - ')[2] or description).strip().casefold()
                descriptions[description] = {name for name, search in organizations.items() if search(organization)}
            names = numeric.get(number, set()) | descriptions[description]
            if not names:
                continue
            matched.update(names)
            if ranges and ranges[-1][1] + 1 == first:
                ranges[-1] = (ranges[-1][0], last)
            else:
                ranges.append((first, last))
    if previous_end < 0:
        raise ValueError('empty ASN feed')
    return ranges, selectors - matched


def write_snapshot(path, ranges):
    payload = ''.join(f'{first} {last}\n' for first, last in ranges).encode('ascii')
    contents = sha256(payload).hexdigest().encode('ascii') + b'\n' + payload
    if path.exists() and path.read_bytes() == contents:
        return
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(contents)
            stream.close()
            temporary.chmod(0o644)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    selectors = read_selectors(CONFIG)
    ranges = []
    if selectors:
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'ip2asn.tsv.gz'
            subprocess.run(['curl', '-4fsSL', '--connect-timeout', '10', '--max-time', '90',
                            FEED, '-o', str(source)], check=True)
            ranges, missing = select_ranges(source, selectors)
        if missing:
            print('Unmatched ASN selectors: ' + ', '.join(sorted(missing)), file=sys.stderr)
    write_snapshot(SNAPSHOT, ranges)
    print(f'Loaded {len(ranges)} IPv4 ranges for ASN mapping')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, EOFError, subprocess.SubprocessError) as error:
        sys.exit(f'ASN update failed: {error}')
