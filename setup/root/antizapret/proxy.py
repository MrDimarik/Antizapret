#!/usr/bin/env -S python3 -u
# -*- coding: utf-8 -*-

import re,subprocess,time,argparse,threading,os
from grp import getgrnam
from ipaddress import IPv4Address, IPv4Network
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer
from dnslib import DNSRecord,RCODE,QTYPE,A
from dnslib.server import DNSServer,DNSHandler,BaseResolver,DNSLogger,TCPServer

MAPPING_SOCKET = '/run/antizapret/asn-map.sock'
MAPPING_NAMES = ('mapping', 'direct_mapping')
EXCLUDED_HOSTS = '/etc/knot-resolver/antizapret-exclude-hosts.txt'


def is_public_address(address):
    return address.is_global and not address.is_multicast

def is_excluded(name, hosts):
    labels = tuple(label.lower() for label in name.label)
    return any(labels[index:] in hosts for index in range(len(labels)))


class MappingHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        try:
            header = self.rfile.read(2)
            if len(header) != 2:
                return
            size = int.from_bytes(header, 'big') * 4
            payload = self.rfile.read(size)
            if not size or len(payload) != size:
                return

            addresses = [IPv4Address(payload[offset:offset + 4]) for offset in range(0, size, 4)]
            if any(not is_public_address(address) for address in addresses):
                return
            mapped = self.server.resolver.get_fake_ips([str(address) for address in addresses], time.time())
            if mapped is not None:
                self.wfile.write(b''.join(IPv4Address(address).packed for address in mapped))
        except (TimeoutError, ConnectionError):
            return


class ProxyResolver(BaseResolver):
    def __init__(self,dns_timeout,fake_cidr,dns_ttl,expire):
        self._env=os.environ.copy()
        self.ip_pool={str(x) for x in IPv4Network(fake_cidr).hosts()}
        self.ip_map = {name: {} for name in MAPPING_NAMES}
        # Loading existing fake IP mapping
        now = time.time()
        for name, entries in self.ip_map.items():
            mapping = subprocess.run(['/usr/sbin/nft', 'list', 'map', 'ip', 'antizapret', name],
                                     stdin=subprocess.DEVNULL, capture_output=True, text=True, env=self._env)
            if mapping.returncode:
                subprocess.run(['/usr/sbin/nft', 'add', 'table', 'ip', 'antizapret'], check=True, env=self._env)
                subprocess.run(['/usr/sbin/nft', 'add', 'map', 'ip', 'antizapret', name,
                                '{ type ipv4_addr : ipv4_addr ; size 131072 ; }'], check=True, env=self._env)
            for fake_ip, real_ip in re.findall(r'(\d+\.\d+\.\d+\.\d+)\s*:\s*(\d+\.\d+\.\d+\.\d+)', mapping.stdout):
                if real_ip in entries or fake_ip not in self.ip_pool:
                    print(f'Restarting: Invalid loaded fake IP in {name}')
                    subprocess.run(['/usr/sbin/nft', 'flush', 'map', 'ip', 'antizapret', name], check=True, env=self._env)
                    os._exit(1)
                self.ip_pool.remove(fake_ip)
                entries[real_ip] = {'fake_ip': fake_ip, 'used': now}
            print(f'Loaded: {len(entries)} fake IPs in {name}')
        self.dns_timeout=dns_timeout
        self.dns_ttl=dns_ttl
        self.expire=expire
        self.lock=threading.Lock()
        self.exclusion_lock = threading.Lock()
        self.exclusion_version = None
        self.excluded_hosts = None
        # Start thread for expire fake IP mapping
        threading.Thread(target=self.expire_mapping_worker,daemon=True).start()

    def get_excluded_hosts(self):
        with self.exclusion_lock:
            try:
                with open(EXCLUDED_HOSTS, 'rb') as snapshot:
                    version = snapshot.readline()
                    if version and version != self.exclusion_version:
                        self.excluded_hosts = {tuple(line.strip().split(b'.')) for line in snapshot if line.strip()}
                        self.exclusion_version = version
            except OSError:
                pass
            return self.excluded_hosts

    def get_fake_ips(self, real_ips, now, name='mapping'):
        with self.lock:
            entries = self.ip_map[name]
            missing = [ip for ip in dict.fromkeys(real_ips) if ip not in entries]
            if len(missing) > len(self.ip_pool):
                print("Error: No fake IP left in IP pool")
                return None
            if missing:
                new = {ip: self.ip_pool.pop() for ip in missing}
                elements = ', '.join(f'{fake} : {real}' for real, fake in new.items())
                rule = f'add element ip antizapret {name} {{ {elements} }}\n'
                try:
                    subprocess.run(['/usr/sbin/nft', '-f', '-'], input=rule.encode(), stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, check=True, env=self._env)
                except (OSError, subprocess.SubprocessError) as error:
                    self.ip_pool.update(new.values())
                    print(f'Could not install {len(new)} fake IP mappings: {error}')
                    return None
                entries.update({real: {'fake_ip': fake, 'used': now} for real, fake in new.items()})
            for ip in real_ips:
                entries[ip]['used'] = now
            return [entries[ip]['fake_ip'] for ip in real_ips]

    def expire_mapping_worker(self):
        while True:
            time.sleep(self.expire)
            try:
                self.expire_mapping()
            except Exception as e:
                print(f"Error: {e}")
                print("Restarting: Expire fake IP mapping failed")
                try:
                    for name in MAPPING_NAMES:
                        subprocess.run(['/usr/sbin/nft', 'flush', 'map', 'ip', 'antizapret', name],
                                       check=True, env=self._env)
                finally:
                    os._exit(2)

    def expire_mapping(self):
        with self.lock:
            cutoff = time.time() - self.expire
            for name, entries in self.ip_map.items():
                expired = [(ip, entry['fake_ip']) for ip, entry in entries.items() if entry['used'] < cutoff]
                if not expired:
                    continue
                addresses = ', '.join(fake for _, fake in expired)
                rule = f'delete element ip antizapret {name} {{ {addresses} }}\n'
                subprocess.run(['/usr/sbin/nft', '-f', '-'], input=rule.encode(), stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=True, env=self._env)
                for real_ip, fake_ip in expired:
                    self.ip_pool.add(fake_ip)
                    del entries[real_ip]
                print(f'Expired: {len(expired)} fake IPs in {name}')

    def resolve(self,request,handler):
        dns, port = handler.server.upstream
        try:
            if handler.protocol=="udp":
                data=request.send(dns,port,timeout=self.dns_timeout)
            else:
                data=request.send(dns,port,tcp=True,timeout=self.dns_timeout)
            reply=DNSRecord.parse(data)
            if request.q.qtype==QTYPE.A:
                name = handler.server.mapping_name
                # The direct listener is selected explicitly by the direct-hosts policy.
                if name != 'direct_mapping':
                    excluded = self.get_excluded_hosts()
                    if excluded is None or is_excluded(request.q.qname, excluded) or any(
                        is_excluded(record.rname, excluded)
                        or (record.rtype == QTYPE.CNAME and is_excluded(record.rdata.label, excluded))
                        for record in reply.rr
                    ):
                        return reply
                for record in reply.rr:
                    record.ttl=self.dns_ttl
                records = [record for record in reply.rr if record.rtype == QTYPE.A]
                if name == 'direct_mapping':
                    records = [record for record in records if is_public_address(IPv4Address(str(record.rdata)))]
                fake_ips = self.get_fake_ips([str(record.rdata) for record in records], time.time(), name)
                if fake_ips is None:
                    reply=request.reply()
                    reply.header.rcode=RCODE.SERVFAIL
                    return reply
                for record, fake_ip in zip(records, fake_ips):
                    record.rdata=A(fake_ip)
        except Exception as e:
            print(f"Error: {e} (qname={request.q.qname} qtype={QTYPE[request.q.qtype]} protocol={handler.protocol})")
            reply=request.reply()
            reply.header.rcode=RCODE.SERVFAIL
        return reply

if __name__=="__main__":
    p=argparse.ArgumentParser(description="Proxy resolver")
    p.add_argument("--dns",default="127.3.3.3:53",help="Upstream DNS server:port (default: 127.3.3.3:53)")
    p.add_argument("--dns-timeout",type=float,default=5,help="Upstream DNS timeout (default: 5s)")
    p.add_argument("--fake-cidr",default="198.18.0.0/15",help="Fake IP CIDR (default: 198.18.0.0/15)")
    p.add_argument("--dns-ttl",type=int,default=300,help="TTL in seconds for A records (default: 300)")
    p.add_argument("--expire",type=int,default=3600,help="Seconds of inactivity before fake IP is removed (default: 3600)")
    p.add_argument("--proxy",default="127.4.4.4:53",help="Local Fake IP proxy listen address:port (default: 127.4.4.4:53)")
    p.add_argument("--direct-dns", default="127.13.13.13:53", help="Local-egress DNS resolver")
    p.add_argument("--direct-proxy", default="127.7.7.7:53", help="Local-egress fake-IP proxy listen address")
    p.add_argument("--log",default="truncated,error",help="Log hooks to enable (default: +truncated,+error,-request,-reply,-recv,-send,-data)")
    p.add_argument("--log-prefix",action="store_true",default=False,help="Log prefix (timestamp/handler/resolver) (default: False)")
    args=p.parse_args()
    def address_port(value):
        address, _, port = value.partition(":")
        return address, int(port or 53)

    TCPServer.request_queue_size = 128
    print("Starting proxy resolver...")
    resolver = ProxyResolver(args.dns_timeout, args.fake_cidr, args.dns_ttl, args.expire)
    mapping_server = ThreadingUnixStreamServer(MAPPING_SOCKET, MappingHandler)
    mapping_server.daemon_threads = True
    mapping_server.resolver = resolver
    os.chown(MAPPING_SOCKET, -1, getgrnam('knot-resolver').gr_gid)
    os.chmod(MAPPING_SOCKET, 0o660)
    mapping_thread = threading.Thread(target=mapping_server.serve_forever, daemon=True)
    mapping_thread.start()
    logger = DNSLogger(args.log, prefix=args.log_prefix)
    servers = []
    listeners = ((args.proxy, args.dns, 'mapping'), (args.direct_proxy, args.direct_dns, 'mapping'),
                 ('127.8.8.8:53', args.direct_dns, 'direct_mapping'))
    for listen, upstream, name in listeners:
        address, port = address_port(listen)
        for tcp in (False, True):
            server = DNSServer(resolver, port=port, address=address, tcp=tcp, logger=logger, handler=DNSHandler)
            server.server.upstream = address_port(upstream)
            server.server.mapping_name = name
            server.start_thread()
            servers.append(server)
        print(f"Started DNS proxy {listen} -> {upstream}")
    while mapping_thread.is_alive() and all(server.thread.is_alive() for server in servers):
        time.sleep(1)
    print("Restarting: A server thread died")
    os._exit(3)
