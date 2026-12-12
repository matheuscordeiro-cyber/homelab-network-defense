#!/usr/bin/env python3
"""
IOC Enricher

Enriquece IOCs (IPs, hashes, domínios, URLs) com threat intelligence.
Suporta: VirusTotal, AbuseIPDB, OTX, Hybrid Analysis, MalwareBazaar, URLhaus.
"""

import argparse
import json
import sys
import time
import hashlib
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict, field
from datetime import datetime
import ipaddress

@dataclass
class IOC:
    value: str
    type: str  # ip, hash, domain, url
    source: str = "manual"
    tags: List[str] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)

@dataclass
class EnrichmentResult:
    ioc: IOC
    timestamp: str
    sources: Dict[str, Any]
    verdict: str  # malicious, suspicious, benign, unknown
    confidence: float  # 0-100
    tags: List[str]
    errors: List[str]

class IOCEnricher:
    def __init__(self, api_keys: Dict[str, str] = None, rate_limit: float = 1.0):
        self.api_keys = api_keys or {}
        self.rate_limit = rate_limit
        self.last_request = 0
        self.cache = {}
    
    def _rate_limit_wait(self):
        elapsed = time.time() - self.last_request
        if elapsed < self.rate_limit:
            time.sleep(self.rate_limit - elapsed)
        self.last_request = time.time()
    
    def identify_type(self, value: str) -> str:
        """Identifica tipo de IOC automaticamente"""
        value = value.strip()
        
        # Hash detection
        if re.match(r'^[a-fA-F0-9]{32}$', value):
            return "md5"
        if re.match(r'^[a-fA-F0-9]{40}$', value):
            return "sha1"
        if re.match(r'^[a-fA-F0-9]{64}$', value):
            return "sha256"
        if re.match(r'^[a-fA-F0-9]{128}$', value):
            return "sha512"
        
        # IP detection
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            pass
        
        # URL detection
        if value.startswith(('http://', 'https://', 'ftp://')):
            return "url"
        
        # Domain detection (simplificado)
        if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$', value):
            return "domain"
        
        return "unknown"
    
    def enrich_hash(self, ioc: IOC) -> Dict[str, Any]:
        """Enriquece hash via múltiplas fontes"""
        results = {}
        
        # VirusTotal
        if self.api_keys.get("virustotal"):
            results["virustotal"] = self._virustotal_hash(ioc.value)
        
        # Hybrid Analysis
        if self.api_keys.get("hybrid_analysis"):
            results["hybrid_analysis"] = self._hybrid_analysis_hash(ioc.value)
        
        # MalwareBazaar (gratuito)
        results["malwarebazaar"] = self._malwarebazaar_hash(ioc.value)
        
        return results
    
    def enrich_ip(self, ioc: IOC) -> Dict[str, Any]:
        """Enriquece IP via múltiplas fontes"""
        results = {}
        
        # AbuseIPDB
        if self.api_keys.get("abuseipdb"):
            results["abuseipdb"] = self._abuseipdb_ip(ioc.value)
        
        # VirusTotal
        if self.api_keys.get("virustotal"):
            results["virustotal"] = self._virustotal_ip(ioc.value)
        
        # OTX AlienVault
        if self.api_keys.get("otx"):
            results["otx"] = self._otx_ip(ioc.value)
        
        # Shodan (se tiver)
        if self.api_keys.get("shodan"):
            results["shodan"] = self._shodan_ip(ioc.value)
        
        # Geolocation básica (gratuito)
        results["geoip"] = self._geoip(ioc.value)
        
        return results
    
    def enrich_domain(self, ioc: IOC) -> Dict[str, Any]:
        """Enriquece domínio via múltiplas fontes"""
        results = {}
        
        # VirusTotal
        if self.api_keys.get("virustotal"):
            results["virustotal"] = self._virustotal_domain(ioc.value)
        
        # OTX
        if self.api_keys.get("otx"):
            results["otx"] = self._otx_domain(ioc.value)
        
        # URLhaus
        results["urlhaus"] = self._urlhaus_domain(ioc.value)
        
        # WHOIS (básico)
        results["whois"] = self._whois(ioc.value)
        
        # DNS resolution
        results["dns"] = self._dns_resolve(ioc.value)
        
        return results
    
    def enrich_url(self, ioc: IOC) -> Dict[str, Any]:
        """Enriquece URL via múltiplas fontes"""
        results = {}
        
        # VirusTotal
        if self.api_keys.get("virustotal"):
            results["virustotal"] = self._virustotal_url(ioc.value)
        
        # URLhaus
        results["urlhaus"] = self._urlhaus_url(ioc.value)
        
        # OTX
        if self.api_keys.get("otx"):
            results["otx"] = self._otx_url(ioc.value)
        
        return results
    
    def _virustotal_hash(self, hash_value: str) -> Dict:
        """Query VirusTotal para hash"""
        self._rate_limit_wait()
        # Implementação real usaria requests para API v3
        return {"status": "not_implemented", "note": "Requires VT API v3 key"}
    
    def _virustotal_ip(self, ip: str) -> Dict:
        return {"status": "not_implemented"}
    
    def _virustotal_domain(self, domain: str) -> Dict:
        return {"status": "not_implemented"}
    
    def _virustotal_url(self, url: str) -> Dict:
        return {"status": "not_implemented"}
    
    def _hybrid_analysis_hash(self, hash_value: str) -> Dict:
        return {"status": "not_implemented"}
    
    def _malwarebazaar_hash(self, hash_value: str) -> Dict:
        """MalwareBazaar API gratuita"""
        self._rate_limit_wait()
        try:
            import requests
            resp = requests.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", "hash": hash_value},
                timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "ok":
                    return data["data"][0]
        except Exception as e:
            return {"error": str(e)}
        return {"query_status": "hash_not_found"}
    
    def _abuseipdb_ip(self, ip: str) -> Dict:
        """AbuseIPDB API"""
        self._rate_limit_wait()
        if not self.api_keys.get("abuseipdb"):
            return {"error": "No API key"}
        try:
            import requests
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": self.api_keys["abuseipdb"], "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()["data"]
        except Exception as e:
            return {"error": str(e)}
        return {}
    
    def _otx_ip(self, ip: str) -> Dict:
        """OTX AlienVault"""
        self._rate_limit_wait()
        try:
            import requests
            resp = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/ipv4/{ip}/general",
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return {}
    
    def _otx_domain(self, domain: str) -> Dict:
        try:
            import requests
            resp = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return {}
    
    def _otx_url(self, url: str) -> Dict:
        try:
            import requests
            # URL encoding para OTX
            import urllib.parse
            encoded = urllib.parse.quote(url, safe='')
            resp = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/url/{encoded}/general",
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return {}
    
    def _shodan_ip(self, ip: str) -> Dict:
        if not self.api_keys.get("shodan"):
            return {"error": "No API key"}
        try:
            import requests
            resp = requests.get(
                f"https://api.shodan.io/shodan/host/{ip}",
                params={"key": self.api_keys["shodan"]},
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception as e:
            return {"error": str(e)}
        return {}
    
    def _geoip(self, ip: str) -> Dict:
        """Geolocalização gratuita via ip-api.com"""
        self._rate_limit_wait()
        try:
            import requests
            resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query", timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    return data
        except Exception:
            pass
        return {}
    
    def _urlhaus_domain(self, domain: str) -> Dict:
        """URLhaus API"""
        self._rate_limit_wait()
        try:
            import requests
            resp = requests.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": domain},
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return {}
    
    def _urlhaus_url(self, url: str) -> Dict:
        self._rate_limit_wait()
        try:
            import requests
            resp = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                timeout=10
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return {}
    
    def _whois(self, domain: str) -> Dict:
        """WHOIS básico"""
        try:
            import whois
            w = whois.whois(domain)
            return {
                "domain_name": w.domain_name,
                "registrar": w.registrar,
                "creation_date": str(w.creation_date) if w.creation_date else None,
                "expiration_date": str(w.expiration_date) if w.expiration_date else None,
                "name_servers": w.name_servers,
                "emails": w.emails
            }
        except Exception as e:
            return {"error": str(e)}
    
    def _dns_resolve(self, domain: str) -> Dict:
        """Resolução DNS"""
        try:
            import dns.resolver
            result = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}
            for rtype in result.keys():
                try:
                    answers = dns.resolver.resolve(domain, rtype)
                    result[rtype] = [str(r) for r in answers]
                except Exception:
                    pass
            return result
        except Exception as e:
            return {"error": str(e)}
    
    def calculate_verdict(self, sources: Dict) -> tuple:
        """Calcula veredito final baseado nas fontes"""
        malicious_count = 0
        suspicious_count = 0
        total_sources = 0
        
        for source, data in sources.items():
            if not data or data.get("error") or data.get("status") in ["not_implemented", "hash_not_found"]:
                continue
            total_sources += 1
            
            # Lógica simplificada por fonte
            if source == "malwarebazaar":
                if data.get("query_status") == "ok":
                    malicious_count += 1
            elif source == "abuseipdb":
                if data.get("abuseConfidenceScore", 0) > 50:
                    malicious_count += 1
                elif data.get("abuseConfidenceScore", 0) > 25:
                    suspicious_count += 1
            elif source == "virustotal":
                # VT: stats.malicious > 0
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                if stats.get("malicious", 0) > 0:
                    malicious_count += 1
                elif stats.get("suspicious", 0) > 0:
                    suspicious_count += 1
        
        if total_sources == 0:
            return "unknown", 0.0
        
        if malicious_count > 0:
            confidence = min(90, 50 + (malicious_count / total_sources) * 40)
            return "malicious", confidence
        elif suspicious_count > 0:
            confidence = min(70, 30 + (suspicious_count / total_sources) * 40)
            return "suspicious", confidence
        else:
            confidence = min(60, (total_sources - malicious_count - suspicious_count) / total_sources * 60)
            return "benign", confidence
    
    def enrich(self, iocs: List[IOC]) -> List[EnrichmentResult]:
        """Enriquece lista de IOCs"""
        results = []
        
        for ioc in iocs:
            if ioc.type == "auto":
                ioc.type = self.identify_type(ioc.value)
            
            # Ensure tags and context are lists/dicts
            if ioc.tags is None:
                ioc.tags = []
            if ioc.context is None:
                ioc.context = {}
            
            print(f"Enriching {ioc.type}: {ioc.value}")
            
            # Enriquecer baseado no tipo
            if ioc.type in ["md5", "sha1", "sha256", "sha512"]:
                sources = self.enrich_hash(ioc)
            elif ioc.type == "ip":
                sources = self.enrich_ip(ioc)
            elif ioc.type == "domain":
                sources = self.enrich_domain(ioc)
            elif ioc.type == "url":
                sources = self.enrich_url(ioc)
            else:
                sources = {}
            
            verdict, confidence = self.calculate_verdict(sources)
            
            # Coletar tags de todas as fontes
            tags: set = set(ioc.tags) if ioc.tags else set()
            context: Dict[str, Any] = dict(ioc.context) if ioc.context else {}
            for source, data in sources.items():
                if isinstance(data, dict):
                    # Tags comuns
                    for key in ["tags", "malware_families", "threat_types", "categories"]:
                        if key in data and isinstance(data[key], list):
                            tags.update(data[key])
                    # Context
                    if "context" in data and isinstance(data["context"], dict):
                        context.update(data["context"])
            
            results.append(EnrichmentResult(
                ioc=ioc,
                timestamp=datetime.utcnow().isoformat() + "Z",
                sources=sources,
                verdict=verdict,
                confidence=confidence,
                tags=list(tags),
                errors=[f"{k}: {v.get('error')}" for k, v in sources.items() if isinstance(v, dict) and v.get("error")]
            ))
        
        return results

def load_iocs_from_file(filepath: Path) -> List[IOC]:
    """Carrega IOCs de arquivo (JSON, TXT, CSV)"""
    iocs = []
    
    if filepath.suffix == ".json":
        with open(filepath) as f:
            data = json.load(f)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, str):
                        iocs.append(IOC(value=item, type="auto"))
                    elif isinstance(item, dict):
                        iocs.append(IOC(**item))
    elif filepath.suffix in [".txt", ".list"]:
        with open(filepath) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    iocs.append(IOC(value=line, type="auto"))
    elif filepath.suffix == ".csv":
        import csv
        with open(filepath) as f:
            reader = csv.DictReader(f)
            for row in reader:
                iocs.append(IOC(**row))
    
    return iocs

def main():
    parser = argparse.ArgumentParser(description="IOC Enricher")
    parser.add_argument("--ioc", action="append", help="Single IOC value")
    parser.add_argument("--type", choices=["auto", "ip", "hash", "domain", "url", "md5", "sha1", "sha256", "sha512"], default="auto", help="IOC type")
    parser.add_argument("--file", type=Path, help="File with IOCs (JSON, TXT, CSV)")
    parser.add_argument("--output", type=Path, default=Path("enrichment-results.json"), help="Output file")
    parser.add_argument("--vt-key", help="VirusTotal API key")
    parser.add_argument("--abuseipdb-key", help="AbuseIPDB API key")
    parser.add_argument("--otx-key", help="OTX AlienVault API key")
    parser.add_argument("--shodan-key", help="Shodan API key")
    parser.add_argument("--hybrid-key", help="Hybrid Analysis API key")
    parser.add_argument("--rate-limit", type=float, default=1.0, help="Requests per second")
    
    args = parser.parse_args()
    
    api_keys = {}
    if args.vt_key:
        api_keys["virustotal"] = args.vt_key
    if args.abuseipdb_key:
        api_keys["abuseipdb"] = args.abuseipdb_key
    if args.otx_key:
        api_keys["otx"] = args.otx_key
    if args.shodan_key:
        api_keys["shodan"] = args.shodan_key
    if args.hybrid_key:
        api_keys["hybrid_analysis"] = args.hybrid_key
    
    enricher = IOCEnricher(api_keys, args.rate_limit)
    
    iocs = []
    if args.ioc:
        for v in args.ioc:
            iocs.append(IOC(value=v, type=args.type))
    elif args.file:
        iocs = load_iocs_from_file(args.file)
    else:
        parser.error("Must provide --ioc or --file")
    
    print(f"Enriching {len(iocs)} IOCs...")
    results = enricher.enrich(iocs)
    
    # Salvar resultados
    output_data = [asdict(r) for r in results]
    with open(args.output, 'w') as f:
        json.dump(output_data, f, indent=2)
    
    # Resumo
    verdicts = {}
    for r in results:
        verdicts[r.verdict] = verdicts.get(r.verdict, 0) + 1
    
    print(f"\nEnrichment Complete:")
    for v, c in verdicts.items():
        print(f"  {v}: {c}")
    print(f"Results saved to: {args.output}")

if __name__ == "__main__":
    import re
    main()