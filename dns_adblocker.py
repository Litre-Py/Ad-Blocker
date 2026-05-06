#!/usr/bin/env python3
"""
AI-Powered Local DNS Service for Ad Blocking

This service intercepts DNS queries and uses AI to identify and block
advertising domains and IPs in real-time.

Features:
- Standard DNS server on port 53 (requires root) or custom port
- AI-based ad domain detection using Ollama (local LLM)
- Local caching for performance
- Blocklist management with multiple sources
- Real-time logging and statistics
"""

import asyncio
import json
import logging
import os
import re
import socket
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Set, Dict, List, Tuple

import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.renderer
import dns.resolver
import ollama

# Configuration
CONFIG = {
    "dns_port": int(os.getenv("DNS_PORT", "5353")),  # Use 5353 by default (no root needed)
    "dns_host": os.getenv("DNS_HOST", "0.0.0.0"),
    "upstream_dns": os.getenv("UPSTREAM_DNS", "8.8.8.8,8.8.4.4").split(","),
    "ollama_model": os.getenv("OLLAMA_MODEL", "qwen2.5:latest"),  # 可改为 qwen3:8b 等
    "ollama_host": os.getenv("OLLAMA_HOST", "http://localhost:11434"),
    "cache_ttl": int(os.getenv("CACHE_TTL", "300")),  # seconds
    "ai_cache_ttl": int(os.getenv("AI_CACHE_TTL", "3600")),  # seconds for AI decisions
    "block_ipv6": os.getenv("BLOCK_IPV6", "false").lower() == "true",
    "log_level": os.getenv("LOG_LEVEL", "INFO"),
    "blocklist_urls": [
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/hosts.txt",
    ],
    "blocklist_file": os.getenv("BLOCKLIST_FILE", "blocklist.txt"),
    "ai_decisions_file": os.getenv("AI_DECISIONS_FILE", "ai_decisions.json"),
}

# Setup logging
logging.basicConfig(
    level=getattr(logging, CONFIG["log_level"]),
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler()],
)
logger = logging.getLogger(__name__)


@dataclass
class DNSStats:
    """Statistics for DNS server"""
    total_queries: int = 0
    blocked_queries: int = 0
    ai_checked: int = 0
    cache_hits: int = 0
    start_time: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> dict:
        uptime = datetime.now() - self.start_time
        return {
            "total_queries": self.total_queries,
            "blocked_queries": self.blocked_queries,
            "ai_checked": self.ai_checked,
            "cache_hits": self.cache_hits,
            "block_rate": f"{(self.blocked_queries / max(1, self.total_queries) * 100):.2f}%",
            "uptime": str(uptime),
        }


class AIDomainClassifier:
    """AI-powered domain classifier for ad detection using Ollama"""
    
    def __init__(self, model: str, host: str):
        self.model = model
        self.host = host
        self.decision_cache: Dict[str, Tuple[bool, datetime]] = {}
        self.decisions_file = CONFIG["ai_decisions_file"]
        self._load_decisions()
        
        # Test connection to Ollama
        try:
            client = ollama.Client(host=host)
            client.list()
            logger.info(f"Ollama client initialized successfully at {host}")
        except Exception as e:
            logger.warning(f"Failed to connect to Ollama at {host}: {e}. AI features will be limited.")
    
    def _load_decisions(self):
        """Load previous AI decisions from file"""
        try:
            if Path(self.decisions_file).exists():
                with open(self.decisions_file, 'r') as f:
                    data = json.load(f)
                    for domain, (is_ad, timestamp) in data.items():
                        self.decision_cache[domain] = (is_ad, datetime.fromisoformat(timestamp))
                logger.info(f"Loaded {len(self.decision_cache)} AI decisions from cache")
        except Exception as e:
            logger.warning(f"Failed to load AI decisions: {e}")
    
    def _save_decisions(self):
        """Save AI decisions to file"""
        try:
            data = {
                domain: (is_ad, ts.isoformat()) 
                for domain, (is_ad, ts) in self.decision_cache.items()
            }
            with open(self.decisions_file, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.warning(f"Failed to save AI decisions: {e}")
    
    def is_cached(self, domain: str) -> bool:
        """Check if domain decision is cached and not expired"""
        if domain in self.decision_cache:
            is_ad, timestamp = self.decision_cache[domain]
            if datetime.now() - timestamp < timedelta(seconds=CONFIG["ai_cache_ttl"]):
                return True
            else:
                del self.decision_cache[domain]
        return False
    
    def get_cached_decision(self, domain: str) -> Optional[bool]:
        """Get cached decision for domain"""
        if domain in self.decision_cache:
            is_ad, timestamp = self.decision_cache[domain]
            if datetime.now() - timestamp < timedelta(seconds=CONFIG["ai_cache_ttl"]):
                return is_ad
            else:
                del self.decision_cache[domain]
        return None
    
    async def classify_domain(self, domain: str) -> bool:
        """
        Use AI (Ollama) to classify if a domain is an advertising domain
        
        Returns:
            True if domain is an ad domain, False otherwise
        """
        # Check cache first
        cached = self.get_cached_decision(domain)
        if cached is not None:
            logger.debug(f"Using cached AI decision for {domain}: {'AD' if cached else 'OK'}")
            return cached
        
        try:
            # Prepare prompt for AI
            prompt = f"""Analyze this domain name and determine if it's primarily used for advertising, tracking, or analytics purposes.

Domain: {domain}

Consider these patterns:
- Contains words like: ad, ads, advert, tracking, tracker, analytics, pixel, beacon, etc.
- Subdomains commonly used for ads: ad., ads., advert., track., analytics., etc.
- Known ad network patterns
- Domains used for user tracking or behavioral advertising

Respond with ONLY "YES" if it's an ad/tracking domain, or "NO" if it appears to be a legitimate content/service domain.
Do not provide any explanation, just YES or NO."""
            
            # Use Ollama client
            client = ollama.Client(host=self.host)
            response = await asyncio.to_thread(
                client.generate,
                model=self.model,
                prompt=prompt,
                options={'temperature': 0.1, 'num_predict': 10}
            )
            
            answer = response['response'].strip().upper()
            is_ad = "YES" in answer
            
            # Cache the decision
            self.decision_cache[domain] = (is_ad, datetime.now())
            self._save_decisions()
            
            logger.info(f"AI classified {domain}: {'AD' if is_ad else 'OK'}")
            return is_ad
            
        except Exception as e:
            logger.error(f"AI classification failed for {domain}: {e}")
            return False


class BlocklistManager:
    """Manages blocklists from multiple sources"""
    
    def __init__(self):
        self.blocked_domains: Set[str] = set()
        self.blocked_ips: Set[str] = set()
        self.blocklist_file = CONFIG["blocklist_file"]
        self._load_local_blocklist()
    
    def _load_local_blocklist(self):
        """Load blocklist from local file"""
        try:
            if Path(self.blocklist_file).exists():
                with open(self.blocklist_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            # Handle hosts file format
                            parts = line.split()
                            if len(parts) >= 2:
                                if self._is_ip(parts[0]):
                                    self.blocked_ips.add(parts[0])
                                self.blocked_domains.add(parts[-1])
                            elif len(parts) == 1:
                                self.blocked_domains.add(parts[0])
                
                logger.info(f"Loaded {len(self.blocked_domains)} domains and {len(self.blocked_ips)} IPs from blocklist")
        except Exception as e:
            logger.warning(f"Failed to load local blocklist: {e}")
    
    def _is_ip(self, value: str) -> bool:
        """Check if string is an IP address"""
        try:
            socket.inet_aton(value)
            return True
        except socket.error:
            try:
                socket.inet_pton(socket.AF_INET6, value)
                return True
            except socket.error:
                return False
    
    async def fetch_blocklists(self):
        """Fetch blocklists from remote URLs"""
        import aiohttp
        
        for url in CONFIG["blocklist_urls"]:
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=30) as response:
                        if response.status == 200:
                            content = await response.text()
                            for line in content.split('\n'):
                                line = line.strip()
                                if line and not line.startswith('#'):
                                    parts = line.split()
                                    if len(parts) >= 2:
                                        self.blocked_domains.add(parts[-1])
                                    elif len(parts) == 1 and '.' in parts[0]:
                                        self.blocked_domains.add(parts[0])
                            
                            logger.info(f"Successfully fetched blocklist from {url}")
            except Exception as e:
                logger.warning(f"Failed to fetch blocklist from {url}: {e}")
    
    def is_blocked(self, domain: str, ip: Optional[str] = None) -> bool:
        """Check if domain or IP is in blocklist"""
        domain_lower = domain.lower()
        
        # Check exact match
        if domain_lower in self.blocked_domains:
            return True
        
        # Check wildcard patterns (simple implementation)
        parts = domain_lower.split('.')
        for i in range(len(parts)):
            wildcard = '*.' + '.'.join(parts[i:])
            if wildcard in self.blocked_domains:
                return True
        
        # Check IP if provided
        if ip and ip in self.blocked_ips:
            return True
        
        return False
    
    def add_to_blocklist(self, domain: str):
        """Add domain to blocklist"""
        self.blocked_domains.add(domain.lower())
        self._save_blocklist()
    
    def _save_blocklist(self):
        """Save blocklist to file"""
        try:
            with open(self.blocklist_file, 'w') as f:
                f.write("# AI-Generated Blocklist\n")
                f.write(f"# Last updated: {datetime.now().isoformat()}\n")
                f.write(f"# Total domains: {len(self.blocked_domains)}\n\n")
                for domain in sorted(self.blocked_domains):
                    f.write(f"0.0.0.0 {domain}\n")
        except Exception as e:
            logger.warning(f"Failed to save blocklist: {e}")


class DNSServer:
    """Main DNS server with AI-powered ad blocking"""
    
    def __init__(self):
        self.port = CONFIG["dns_port"]
        self.host = CONFIG["dns_host"]
        self.upstream_dns = CONFIG["upstream_dns"]
        self.cache: Dict[str, Tuple[any, datetime]] = {}
        self.stats = DNSStats()
        self.blocklist = BlocklistManager()
        self.ai_classifier = AIDomainClassifier(
            CONFIG["ollama_model"], 
            CONFIG["ollama_host"]
        )
        self.suspicious_patterns = [
            r'.*ad[s]?[.-].*',
            r'.*track[.-].*',
            r'.*analytics[.-].*',
            r'.*pixel[.-].*',
            r'.*beacon[.-].*',
            r'.*telemetry[.-].*',
            r'^ad[0-9]*\..*',
            r'^ads[0-9]*\..*',
        ]
    
    def _check_suspicious_patterns(self, domain: str) -> bool:
        """Check domain against suspicious patterns"""
        domain_lower = domain.lower()
        for pattern in self.suspicious_patterns:
            if re.match(pattern, domain_lower):
                return True
        return False
    
    async def resolve_upstream(self, domain: str, qtype: int) -> Optional[dns.message.Message]:
        """Resolve query using upstream DNS servers"""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = self.upstream_dns
        resolver.timeout = 5
        resolver.lifetime = 5
        
        try:
            qtype_str = dns.rdatatype.to_text(qtype)
            answers = await asyncio.to_thread(resolver.resolve, domain, qtype_str)
            
            # Create response message
            response = dns.message.make_response(dns.message.make_query(domain, qtype_str))
            response.set_rcode(dns.rcode.NOERROR)
            
            for rdata in answers:
                ttl = answers.ttl if hasattr(answers, 'ttl') else 300
                # Use absolute name (with trailing dot) to avoid origin issues
                abs_domain = domain if domain.endswith('.') else domain + '.'
                response.answer.append(
                    dns.rrset.from_text(abs_domain, ttl, dns.rdataclass.IN, qtype_str, str(rdata))
                )
            
            return response
        except Exception as e:
            logger.debug(f"Upstream resolution failed for {domain}: {e}")
            return None
    
    def _create_nxresponse(self, query: dns.message.Message) -> dns.message.Message:
        """Create NXDOMAIN response (for blocked domains)"""
        response = dns.message.make_response(query)
        response.set_rcode(dns.rcode.NXDOMAIN)
        return response
    
    def _create_refused_response(self, query: dns.message.Message) -> dns.message.Message:
        """Create REFUSED response"""
        response = dns.message.make_response(query)
        response.set_rcode(dns.rcode.REFUSED)
        return response
    
    async def handle_query(self, data: bytes, addr: tuple) -> Optional[bytes]:
        """Handle incoming DNS query"""
        self.stats.total_queries += 1
        
        try:
            query = dns.message.from_wire(data)
            
            # Only handle standard queries
            if query.opcode() != dns.opcode.QUERY:
                return None
            
            # Get question
            if not query.question:
                return None
            question = query.question[0]
            
            domain = question.name.to_text().rstrip('.')
            qtype = question.rdtype
            
            logger.info(f"Query: {domain} ({dns.rdatatype.to_text(qtype)}) from {addr[0]}")
            
            # Check cache
            cache_key = f"{domain}:{qtype}"
            if cache_key in self.cache:
                response, expiry = self.cache[cache_key]
                if datetime.now() < expiry:
                    self.stats.cache_hits += 1
                    logger.debug(f"Cache hit for {domain}")
                    return response.to_wire()
                else:
                    del self.cache[cache_key]
            
            # Check blocklist first
            if self.blocklist.is_blocked(domain):
                self.stats.blocked_queries += 1
                logger.warning(f"BLOCKED (blocklist): {domain}")
                response = self._create_nxresponse(query)
                self._cache_response(cache_key, response)
                return response.to_wire()
            
            # Check suspicious patterns
            should_check_ai = False
            if self._check_suspicious_patterns(domain):
                should_check_ai = True
                logger.debug(f"Suspicious pattern detected for {domain}")
            
            # AI classification for suspicious domains
            if should_check_ai and self.ai_classifier.client:
                self.stats.ai_checked += 1
                
                # Check AI cache first
                if not self.ai_classifier.is_cached(domain):
                    is_ad = await self.ai_classifier.classify_domain(domain)
                    if is_ad:
                        self.blocklist.add_to_blocklist(domain)
                        self.stats.blocked_queries += 1
                        logger.warning(f"BLOCKED (AI): {domain}")
                        response = self._create_nxresponse(query)
                        self._cache_response(cache_key, response)
                        return response.to_wire()
                else:
                    is_ad = self.ai_classifier.get_cached_decision(domain)
                    if is_ad:
                        self.stats.blocked_queries += 1
                        logger.warning(f"BLOCKED (AI cached): {domain}")
                        response = self._create_nxresponse(query)
                        self._cache_response(cache_key, response)
                        return response.to_wire()
            
            # Resolve upstream
            response = await self.resolve_upstream(domain, qtype)
            
            if response:
                self._cache_response(cache_key, response)
                return response.to_wire()
            else:
                logger.warning(f"Failed to resolve {domain}")
                response = self._create_nxresponse(query)
                return response.to_wire()
                
        except Exception as e:
            logger.error(f"Error handling query: {e}", exc_info=True)
            return None
    
    def _cache_response(self, cache_key: str, response: dns.message.Message):
        """Cache DNS response"""
        ttl = CONFIG["cache_ttl"]
        # Try to extract actual TTL from response
        if response.answer:
            min_ttl = min(rrset.ttl for rrset in response.answer)
            ttl = min(ttl, min_ttl)
        
        expiry = datetime.now() + timedelta(seconds=ttl)
        self.cache[cache_key] = (response, expiry)
    
    async def run_udp_server(self):
        """Run UDP DNS server"""
        loop = asyncio.get_event_loop()
        
        class DNSProtocol(asyncio.DatagramProtocol):
            def __init__(self, dns_server):
                self.dns_server = dns_server
                self.transport = None
            
            def connection_made(self, transport):
                self.transport = transport
            
            def datagram_received(self, data, addr):
                asyncio.create_task(self.dns_server.handle_datagram(self, data, addr))
            
            def error_received(self, exc):
                logger.error(f"UDP error: {exc}")
            
            def connection_lost(self, exc):
                if exc:
                    logger.error(f"UDP connection lost: {exc}")
        
        protocol = DNSProtocol(self)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=(self.host, self.port),
            family=socket.AF_INET
        )
        
        logger.info(f"DNS server running on {self.host}:{self.port} (UDP)")
        return transport
    
    async def handle_datagram(self, protocol, data: bytes, addr: tuple):
        """Handle UDP datagram"""
        try:
            response_data = await self.handle_query(data, addr)
            if response_data and protocol.transport:
                protocol.transport.sendto(response_data, addr)
        except Exception as e:
            logger.error(f"Error in datagram handling: {e}", exc_info=True)
    
    async def run_tcp_server(self):
        """Run TCP DNS server"""
        async def handle_client(reader, writer):
            try:
                # Read length prefix (2 bytes)
                length_data = await reader.readexactly(2)
                length = struct.unpack('>H', length_data)[0]
                
                # Read query
                data = await reader.readexactly(length)
                
                # Get client address
                addr = writer.get_extra_info('peername') or ('tcp-client', 0)
                
                # Handle query
                response = await self.handle_query(data, addr)
                
                if response:
                    # Write length prefix + response
                    writer.write(struct.pack('>H', len(response)))
                    writer.write(response)
                    await writer.drain()
            except asyncio.IncompleteReadError:
                pass
            except Exception as e:
                logger.error(f"TCP client error: {e}")
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except:
                    pass
        
        server = await asyncio.start_server(
            handle_client, 
            self.host, 
            self.port,
            family=socket.AF_INET
        )
        
        logger.info(f"DNS server running on {self.host}:{self.port} (TCP)")
        return server
    
    async def print_stats(self):
        """Periodically print statistics"""
        while True:
            await asyncio.sleep(60)
            stats = self.stats.to_dict()
            logger.info(f"=== DNS Stats ===")
            for key, value in stats.items():
                logger.info(f"{key}: {value}")
            logger.info(f"Blocklist size: {len(self.blocklist.blocked_domains)} domains")
            logger.info(f"AI decisions cached: {len(self.ai_classifier.decision_cache)}")
    
    async def refresh_blocklists(self):
        """Periodically refresh blocklists"""
        while True:
            await asyncio.sleep(3600)  # Every hour
            logger.info("Refreshing blocklists...")
            await self.blocklist.fetch_blocklists()


async def main():
    """Main entry point"""
    logger.info("=" * 60)
    logger.info("AI-Powered DNS Ad Blocker")
    logger.info("=" * 60)
    logger.info(f"Configuration:")
    logger.info(f"  DNS Port: {CONFIG['dns_port']}")
    logger.info(f"  DNS Host: {CONFIG['dns_host']}")
    logger.info(f"  Upstream DNS: {CONFIG['upstream_dns']}")
    logger.info(f"  AI Model: {CONFIG['ollama_model']} (Ollama)")
    logger.info(f"  Ollama Host: {CONFIG['ollama_host']}")
    logger.info("=" * 60)
    
    # Create DNS server instance
    dns_server = DNSServer()
    
    # Fetch initial blocklists
    logger.info("Loading blocklists...")
    await dns_server.blocklist.fetch_blocklists()
    
    # Create tasks for servers
    tasks = []
    
    # UDP server
    udp_transport = await dns_server.run_udp_server()
    tasks.append(asyncio.create_task(print_server_info("UDP")))
    
    # TCP server
    tcp_server = await dns_server.run_tcp_server()
    tasks.append(asyncio.create_task(print_server_info("TCP")))
    
    # Stats printer
    tasks.append(asyncio.create_task(dns_server.print_stats()))
    
    # Blocklist refresher
    tasks.append(asyncio.create_task(dns_server.refresh_blocklists()))
    
    logger.info("\nSetup complete! Configure your devices to use this DNS server:")
    logger.info(f"  DNS Server: <server-ip>:{CONFIG['dns_port']}")
    logger.info(f"\nTo test: dig @localhost -p {CONFIG['dns_port']} example.com")
    logger.info("=" * 60)
    
    # Keep running
    try:
        await asyncio.gather(*tasks)
    except KeyboardInterrupt:
        logger.info("\nShutting down...")
    finally:
        udp_transport.close()
        tcp_server.close()
        await tcp_server.wait_closed()


async def print_server_info(protocol: str):
    """Keep server info task alive"""
    while True:
        await asyncio.sleep(300)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
