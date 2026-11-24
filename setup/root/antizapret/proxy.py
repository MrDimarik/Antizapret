#!/usr/bin/env -S python3 -u
# -*- coding: utf-8 -*-

import re,subprocess,time,argparse,threading,os
from ipaddress import IPv4Network
from dnslib import DNSRecord,RCODE,QTYPE,A
from dnslib.server import DNSServer,DNSHandler,BaseResolver,DNSLogger,TCPServer

class ProxyResolver(BaseResolver):
    def __init__(self,dns_timeout,fake_cidr,dns_ttl,expire):
        self._env=os.environ.copy()
        self.ip_pool={str(x) for x in IPv4Network(fake_cidr).hosts()}
        self.ip_map={}
        # Loading existing fake IP mapping
        mapping=subprocess.run(["/usr/sbin/nft","list","map","ip","antizapret","mapping"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,env=self._env)
        if mapping.returncode:
            subprocess.run(["/usr/sbin/nft","add","table","ip","antizapret"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False,env=self._env)
            subprocess.run(["/usr/sbin/nft","add","map","ip","antizapret","mapping","{","type","ipv4_addr",":","ipv4_addr",";","size","131072",";","}"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,env=self._env)
        now=time.time()
        for fake_ip,real_ip in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s*:\s*(\d+\.\d+\.\d+\.\d+)",mapping.stdout):
            if not self.mapping_ip(real_ip,fake_ip,now):
                print("Restarting: Invalid loaded fake IP mapping")
                try:
                    subprocess.run(["/usr/sbin/nft","flush","map","ip","antizapret","mapping"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,env=self._env)
                finally:
                    os._exit(1)
        print(f"Loaded: {len(self.ip_map)} fake IPs")
        self.dns_timeout=dns_timeout
        self.dns_ttl=dns_ttl
        self.expire=expire
        self.lock=threading.Lock()
        # Start thread for expire fake IP mapping
        threading.Thread(target=self.expire_mapping_worker,daemon=True).start()

    def get_fake_ip(self,real_ip,now):
        with self.lock:
            entry=self.ip_map.get(real_ip)
            if entry:
                entry["used"]=now
                return entry["fake_ip"]
            if not self.ip_pool:
                print("Error: No fake IP left in IP pool")
                return None
            fake_ip=self.ip_pool.pop()
            self.ip_map[real_ip]={"fake_ip": fake_ip,"used": now}
        try:
            subprocess.run(["/usr/sbin/nft","add","element","ip","antizapret","mapping","{",fake_ip,":",real_ip,"}"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,env=self._env)
        except Exception as e:
            print(f"Error: {e} (real_ip={real_ip} fake_ip={fake_ip})")
            with self.lock:
                del self.ip_map[real_ip]
                self.ip_pool.add(fake_ip)
            subprocess.run(["/usr/sbin/nft","delete","element","ip","antizapret","mapping","{",fake_ip,"}"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False,env=self._env)
            return None
        #print(f"Mapping: {fake_ip} to {real_ip}")
        return fake_ip

    def mapping_ip(self,real_ip,fake_ip,now):
        if self.ip_map.get(real_ip):
            print(f"Error: Real IP {real_ip} already mapped")
            return False
        if fake_ip not in self.ip_pool:
            print(f"Error: Fake IP {fake_ip} not in IP pool")
            return False
        self.ip_pool.discard(fake_ip)
        self.ip_map[real_ip]={"fake_ip": fake_ip,"used": now}
        #print(f"Mapping: {fake_ip} to {real_ip}")
        return True

    def expire_mapping_worker(self):
        while True:
            time.sleep(self.expire)
            try:
                self.expire_mapping()
            except Exception as e:
                print(f"Error: {e}")
                print("Restarting: Expire fake IP mapping failed")
                try:
                    subprocess.run(["/usr/sbin/nft","flush","map","ip","antizapret","mapping"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,env=self._env)
                finally:
                    os._exit(2)

    def expire_mapping(self):
        with self.lock:
            now=time.time()
            expired=[]
            mapping_ips=[]
            for real_ip,entry in self.ip_map.items():
                if now - entry["used"] > self.expire:
                    expired.append((real_ip,entry["fake_ip"]))
            for real_ip,fake_ip in expired:
                self.ip_pool.add(fake_ip)
                del self.ip_map[real_ip]
                mapping_ips.append(fake_ip)
                #print(f"Unmapping: {fake_ip} to {real_ip}")
        if expired:
            rule = "delete element ip antizapret mapping { " + ", ".join(mapping_ips) + " }"
            subprocess.run(["/usr/sbin/nft", "-f", "-"], input=rule.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, env=self._env)
            print(f"Expired: {len(expired)} fake IPs")

    def resolve(self,request,handler):
        dns, port = handler.server.upstream
        try:
            if handler.protocol=="udp":
                data=request.send(dns,port,timeout=self.dns_timeout)
            else:
                data=request.send(dns,port,tcp=True,timeout=self.dns_timeout)
            reply=DNSRecord.parse(data)
            if request.q.qtype==QTYPE.A:
                now=time.time()
                for record in reply.rr:
                    record.ttl=self.dns_ttl
                    if record.rtype!=QTYPE.A:
                        continue
                    real_ip=str(record.rdata)
                    fake_ip=self.get_fake_ip(real_ip,now)
                    if not fake_ip:
                        reply=request.reply()
                        reply.header.rcode=RCODE.SERVFAIL
                        return reply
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
    logger = DNSLogger(args.log, prefix=args.log_prefix)
    servers = []
    for listen, upstream in ((args.proxy, args.dns), (args.direct_proxy, args.direct_dns)):
        address, port = address_port(listen)
        for tcp in (False, True):
            server = DNSServer(resolver, port=port, address=address, tcp=tcp, logger=logger, handler=DNSHandler)
            server.server.upstream = address_port(upstream)
            server.start_thread()
            servers.append(server)
        print(f"Started DNS proxy {listen} -> {upstream}")
    while all(server.thread.is_alive() for server in servers):
        time.sleep(1)
    print("Restarting: A server thread died")
    os._exit(3)
