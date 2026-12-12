# IOC Enricher

Multi-source IOC enrichment with verdict scoring and confidence ratings.

## Installation

```bash
pip install -r requirements.txt

# Set API keys as environment variables (never commit keys!)
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
export OTX_API_KEY="your_otx_key"
export HYBRID_ANALYSIS_API_KEY="your_hybrid_analysis_key"
export MALWAREBAZAAR_API_KEY="your_malwarebazaar_key"
export URLHAUS_API_KEY="your_urlhaus_key"
```

## Usage

```bash
# Enrich single IOC
python main.py --ioc "8.8.8.8" --type ip

# Enrich multiple IOCs from file
python main.py --file iocs.txt --output enriched.json

# Enrich with specific sources
python main.py --ioc "malware.exe" --type hash --sources virustotal,hybrid_analysis,malwarebazaar

# Batch enrich with rate limiting
python main.py --file iocs.csv --rate-limit 4 --output results.jsonl

# Get summary report
python main.py --file iocs.txt --report summary.html
```

## Options

```
--ioc VALUE              Single IOC value
--type TYPE              IOC type: ip, hash, domain, url
--file FILE              Input file (one IOC per line or CSV with type column)
--sources LIST           Comma-separated sources (default: all)
--rate-limit N           Requests per second per source (default: 4)
--timeout N              Request timeout in seconds (default: 30)
--output FILE            Output file (JSON/JSONL)
--report FILE            Generate HTML summary report
--min-confidence N       Minimum confidence threshold (0-100, default: 50)
--cache-dir DIR          Cache directory for API responses
--verbose                Verbose output
```

## Supported Sources

| Source | Types | Rate Limit | Notes |
|--------|-------|------------|-------|
| VirusTotal | ip, hash, domain, url | 4 req/s | Requires API key |
| AbuseIPDB | ip | 1 req/s | Requires API key |
| AlienVault OTX | ip, hash, domain, url | 10 req/s | Requires API key |
| Hybrid Analysis | hash | 1 req/s | Requires API key |
| MalwareBazaar | hash | 10 req/s | Requires API key (optional) |
| URLhaus | url, domain | 10 req/s | No key required |

## Output Format

```json
{
  "ioc": {
    "value": "8.8.8.8",
    "type": "ip",
    "tags": ["dns", "google"],
    "context": {"source": "user_input"}
  },
  "enrichments": [
    {
      "source": "virustotal",
      "verdict": "clean",
      "confidence": 95,
      "details": {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 85,
        "undetected": 12
      },
      "timestamp": "2024-01-15T10:30:00Z"
    }
  ],
  "aggregate": {
    "verdict": "clean",
    "confidence": 92,
    "sources_checked": 6,
    "sources_positive": 0
  }
}
```

## Verdict Scoring

- **malicious**: ≥3 sources flag as malicious, confidence ≥70
- **suspicious**: 1-2 sources flag, or confidence 50-70
- **clean**: No malicious flags, confidence ≥50
- **unknown**: Insufficient sources or confidence <50

## CI/CD Integration

```yaml
# Enrich IOCs from detection alerts
- name: Enrich Alert IOCs
  run: |
    python tools/ioc-enricher/main.py --file alert_iocs.json --rate-limit 4 --output enriched_iocs.json
    python -c "
import json
with open('enriched_iocs.json') as f:
    for line in f:
        data = json.loads(line)
        if data['aggregate']['verdict'] == 'malicious':
            print(f'::error::Malicious IOC: {data[\"ioc\"][\"value\"]}')
            exit(1)
"
```

## Architecture

- `IOC`: Dataclass (value, type, tags, context)
- `EnrichmentResult`: Dataclass (source, verdict, confidence, details, timestamp)
- `EnricherBase`: Abstract base class for sources
- `VirusTotalEnricher`, `AbuseIPDBEnricher`, `OTXEnricher`, `HybridAnalysisEnricher`, `MalwareBazaarEnricher`, `URLhausEnricher`: Source implementations
- `EnrichmentEngine`: Orchestrates parallel enrichment with rate limiting
- `VerdictAggregator`: Combines multi-source results into final verdict

## Air-Gapped Operation

For offline environments, use cached enrichments:

```bash
# Pre-populate cache in connected environment
python main.py --file iocs.txt --cache-dir ./cache

# Copy cache to air-gapped system
# Then run with --offline flag
python main.py --file iocs.txt --cache-dir ./cache --offline
```

## Security Notes

- **Never commit API keys** - Use environment variables or secret managers
- Keys are referenced via `os.getenv()` in code
- Rate limiting prevents API abuse
- Cache reduces redundant API calls
- All HTTP requests use TLS verification