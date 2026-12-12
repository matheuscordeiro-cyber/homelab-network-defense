#!/usr/bin/env python3
"""
Detection Validator Tool

Valida regras de detecção (Sigma, Wazuh, Suricata, YARA) contra eventos de teste.
Executa offline (sem SIEM) ou online (via API).

Usage:
    python validate.py --rule rule.yml --test-event event.json
    python validate.py --rules-dir detections/sigma --timerange 1h --online
    python validate.py --hunt --rule rule.yml --timerange 7d
"""

import argparse
import json
import sys
import yaml
import re
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime, timedelta
import subprocess

@dataclass
class ValidationResult:
    rule_id: str
    rule_title: str
    matched: bool
    matched_fields: Dict[str, Any]
    latency_ms: float
    errors: List[str]

class SigmaValidator:
    """Validador offline para regras Sigma usando sigma-cli ou pySigma"""
    
    def __init__(self, sigma_cli_path: str = "sigma"):
        self.sigma_cli = sigma_cli_path
        self.backend = "splunk"  # Default, can be changed
    
    def validate_rule(self, rule_path: Path, test_event: Dict) -> ValidationResult:
        """Valida uma regra Sigma contra um evento de teste"""
        try:
            # Converter regra para query do backend
            result = subprocess.run(
                [self.sigma_cli, "convert", "-t", self.backend, "-f", "yaml", str(rule_path)],
                capture_output=True, text=True, timeout=30
            )
            
            if result.returncode != 0:
                return ValidationResult(
                    rule_id=rule_path.stem,
                    rule_title="Unknown",
                    matched=False,
                    matched_fields={},
                    latency_ms=0,
                    errors=[f"Sigma conversion failed: {result.stderr}"]
                )
            
            query = result.stdout.strip()
            
            # Para validação offline simples, verificar se campos do evento matcham a query
            # Em produção, usar sigma-cli com --pipeline para testar contra eventos reais
            matched = self._simple_match(query, test_event)
            
            # Extrair título da regra
            with open(rule_path) as f:
                rule_yaml = yaml.safe_load(f)
            title = rule_yaml.get("title", rule_path.stem)
            
            return ValidationResult(
                rule_id=rule_yaml.get("id", rule_path.stem),
                rule_title=title,
                matched=matched,
                matched_fields=self._extract_matched_fields(query, test_event),
                latency_ms=0,  # Offline
                errors=[]
            )
        except Exception as e:
            return ValidationResult(
                rule_id=rule_path.stem,
                rule_title="Unknown",
                matched=False,
                matched_fields={},
                latency_ms=0,
                errors=[str(e)]
            )
    
    def _simple_match(self, query: str, event: Dict) -> bool:
        """Matching simples para validação offline"""
        # Implementação básica - em produção usar sigma-cli test
        query_lower = query.lower()
        event_str = json.dumps(event).lower()
        
        # Extrair termos de busca da query (simplificado)
        terms = re.findall(r'["\']([^"\']+)["\']', query)
        for term in terms:
            if term.lower() not in event_str:
                return False
        return True
    
    def _extract_matched_fields(self, query: str, event: Dict) -> Dict:
        """Extrai quais campos do evento matcharam"""
        matched = {}
        query_lower = query.lower()
        for key, value in event.items():
            if str(value).lower() in query_lower:
                matched[key] = value
        return matched

class WazuhValidator:
    """Validador para regras Wazuh via API"""
    
    def __init__(self, api_url: str, username: str, password: str):
        self.api_url = api_url.rstrip('/')
        self.username = username
        self.password = password
        self.token = None
    
    def authenticate(self) -> bool:
        """Autentica na API do Wazuh"""
        try:
            import requests
            resp = requests.post(
                f"{self.api_url}/security/user/authenticate",
                auth=(self.username, self.password),
                verify=False
            )
            if resp.status_code == 200:
                self.token = resp.json()['data']['token']
                return True
        except Exception:
            pass
        return False
    
    def check_alerts(self, rule_id: int, timerange_minutes: int = 60) -> List[Dict]:
        """Busca alertas para uma regra específica"""
        if not self.token:
            return []
        
        try:
            import requests
            headers = {"Authorization": f"Bearer {self.token}"}
            # Wazuh API endpoint para alertas
            resp = requests.get(
                f"{self.api_url}/alerts",
                headers=headers,
                params={
                    "rule_id": rule_id,
                    "timerange": f"{timerange_minutes}m",
                    "limit": 100
                },
                verify=False
            )
            if resp.status_code == 200:
                return resp.json().get('data', {}).get('affected_items', [])
        except Exception:
            pass
        return []

class SuricataValidator:
    """Validador para regras Suricata via Eve JSON"""
    
    def __init__(self, eve_log_path: str = "/var/log/suricata/eve.json"):
        self.eve_log = Path(eve_log_path)
    
    def check_alerts(self, signature_id: int, timerange_minutes: int = 60) -> List[Dict]:
        """Busca alertas Suricata por signature ID"""
        alerts = []
        cutoff = datetime.now() - timedelta(minutes=timerange_minutes)
        
        try:
            with open(self.eve_log) as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        if event.get("event_type") == "alert":
                            alert = event.get("alert", {})
                            if alert.get("signature_id") == signature_id:
                                ts = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
                                if ts >= cutoff:
                                    alerts.append(event)
                    except json.JSONDecodeError:
                        continue
        except Exception:
            pass
        return alerts

class DetectionValidator:
    """Orquestrador principal de validação"""
    
    def __init__(self, args):
        self.args = args
        self.sigma = SigmaValidator()
        self.wazuh: Optional[WazuhValidator] = None
        self.suricata: Optional[SuricataValidator] = None
    
    def load_test_event(self, path: Path) -> Dict:
        """Carrega evento de teste (JSON ou YAML)"""
        with open(path) as f:
            if path.suffix in ['.yaml', '.yml']:
                return yaml.safe_load(f)
            return json.load(f)
    
    def validate_single_rule(self, rule_path: Path, test_event: Dict) -> ValidationResult:
        """Valida uma regra Sigma contra evento"""
        if rule_path.suffix in ['.yaml', '.yml']:
            return self.sigma.validate_rule(rule_path, test_event)
        # TODO: Wazuh/Suricata/YARA single rule validation
        return ValidationResult(rule_path.stem, "Unknown", False, {}, 0, ["Unsupported rule format"])
    
    def validate_directory(self, rules_dir: Path, test_events: List[Dict]) -> List[ValidationResult]:
        """Valida todas as regras em um diretório"""
        results = []
        for rule_file in rules_dir.rglob("*.yml"):
            for event in test_events:
                result = self.validate_single_rule(rule_file, event)
                results.append(result)
        return results
    
    def hunt(self, rule_path: Path, timerange_minutes: int) -> List[Dict]:
        """Busca histórico de alertas para uma regra (online)"""
        # TODO: Implementar busca online via APIs
        return []
    
    def generate_report(self, results: List[ValidationResult], output_path: Path):
        """Gera relatório de validação"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "summary": {
                "total_rules": len(results),
                "matched": sum(1 for r in results if r.matched),
                "failed": sum(1 for r in results if r.errors),
                "match_rate": sum(1 for r in results if r.matched) / len(results) if results else 0
            },
            "results": [
                {
                    "rule_id": r.rule_id,
                    "title": r.rule_title,
                    "matched": r.matched,
                    "matched_fields": r.matched_fields,
                    "latency_ms": r.latency_ms,
                    "errors": r.errors
                }
                for r in results
            ]
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Also generate markdown summary
        md_path = output_path.with_suffix('.md')
        with open(md_path, 'w') as f:
            f.write(f"# Detection Validation Report\n\n")
            f.write(f"**Generated**: {report['timestamp']}\n\n")
            f.write(f"## Summary\n\n")
            f.write(f"| Metric | Value |\n|--------|-------|\n")
            for k, v in report['summary'].items():
                f.write(f"| {k} | {v} |\n")
            f.write(f"\n## Results\n\n")
            f.write(f"| Rule ID | Title | Matched | Errors |\n|---------|-------|---------|--------|\n")
            for r in results:
                f.write(f"| {r.rule_id} | {r.rule_title} | {'✅' if r.matched else '❌'} | {len(r.errors)} |\n")

def main():
    parser = argparse.ArgumentParser(description="Detection Validator Tool")
    parser.add_argument("--rule", type=Path, help="Single rule file to validate")
    parser.add_argument("--rules-dir", type=Path, help="Directory with rules to validate")
    parser.add_argument("--test-event", type=Path, help="Test event file (JSON/YAML)")
    parser.add_argument("--test-events-dir", type=Path, help="Directory with test events")
    parser.add_argument("--timerange", type=str, default="1h", help="Time range for online hunt (e.g., 1h, 7d)")
    parser.add_argument("--online", action="store_true", help="Enable online validation (Wazuh/Suricata APIs)")
    parser.add_argument("--wazuh-url", help="Wazuh API URL")
    parser.add_argument("--wazuh-user", help="Wazuh username")
    parser.add_argument("--wazuh-pass", help="Wazuh password")
    parser.add_argument("--suricata-eve", help="Suricata eve.json path")
    parser.add_argument("--hunt", action="store_true", help="Hunt mode - search historical alerts")
    parser.add_argument("--output", type=Path, default="validation-report.json", help="Output report path")
    parser.add_argument("--backend", default="splunk", choices=["splunk", "elasticsearch", "kql", "sentinel", "datadog", "panther"], help="Sigma backend")
    
    args = parser.parse_args()
    
    validator = DetectionValidator(args)
    validator.sigma.backend = args.backend
    
    # Initialize online validators if needed
    if args.online:
        if args.wazuh_url and args.wazuh_user and args.wazuh_pass:
            validator.wazuh = WazuhValidator(args.wazuh_url, args.wazuh_user, args.wazuh_pass)
            validator.wazuh.authenticate()
        if args.suricata_eve:
            validator.suricata = SuricataValidator(args.suricata_eve)
    
    # Load test events
    test_events = []
    if args.test_event:
        test_events.append(validator.load_test_event(args.test_event))
    elif args.test_events_dir:
        for event_file in args.test_events_dir.glob("*.json"):
            test_events.append(validator.load_test_event(event_file))
        for event_file in args.test_events_dir.glob("*.yaml"):
            test_events.append(validator.load_test_event(event_file))
        for event_file in args.test_events_dir.glob("*.yml"):
            test_events.append(validator.load_test_event(event_file))
    
    # Hunt mode
    if args.hunt and args.rule:
        timerange_min = parse_timerange(args.timerange)
        results = validator.hunt(args.rule, timerange_min)
        print(json.dumps(results, indent=2))
        return
    
    # Validation
    results = []
    if args.rule and test_events:
        for event in test_events:
            results.append(validator.validate_single_rule(args.rule, event))
    elif args.rules_dir and test_events:
        results = validator.validate_directory(args.rules_dir, test_events)
    else:
        parser.error("Need --rule or --rules-dir with --test-event or --test-events-dir")
    
    # Generate report
    validator.generate_report(results, args.output)
    
    # Print summary
    matched = sum(1 for r in results if r.matched)
    print(f"\nValidation Complete: {matched}/{len(results)} rules matched")
    print(f"Report: {args.output}")
    print(f"Markdown: {args.output.with_suffix('.md')}")

def parse_timerange(tr: str) -> int:
    """Converte timerange string para minutos"""
    tr = tr.lower()
    if tr.endswith('m'):
        return int(tr[:-1])
    if tr.endswith('h'):
        return int(tr[:-1]) * 60
    if tr.endswith('d'):
        return int(tr[:-1]) * 60 * 24
    return 60

if __name__ == "__main__":
    main()