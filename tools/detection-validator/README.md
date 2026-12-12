# Detection Validator

CLI tool for validating detection rules (Sigma, Wazuh, Suricata) with offline and online modes.

## Installation

```bash
pip install -r requirements.txt
# For Sigma validation, install sigma-cli:
# pip install sigmatools
# Or: pip install pysigma
```

## Usage

```bash
# Validate Sigma rule file
python validate.py --rule detections/sigma/host/process_creation_suspicious.yml

# Validate all rules in directory
python validate.py --rules-dir detections/sigma/ --backend splunk

# Validate with test event
python validate.py --rule rule.yml --test-event test_events/windows/process_creation.json

# Hunt mode - validate against time range
python validate.py --hunt --timerange "2024-01-01T00:00:00Z/2024-01-02T00:00:00Z"

# Online validation (requires API access)
python validate.py --rule rule.yml --online

# Wazuh rule validation
python validate.py --wazuh-rule configs/wazuh/rules/local_rules.xml --test-event test.log

# Suricata rule validation
python validate.py --suricata-rule configs/suricata/rules/custom.rules --test-event eve.json
```

## Options

```
--rule FILE              Single rule file to validate
--rules-dir DIR          Directory with rule files
--test-event FILE        Test event (JSON) to validate against
--timerange RANGE        Time range for hunt mode (ISO 8601)
--backend BACKEND        Sigma backend (splunk, elastic, kql, datadog, panther, etc.)
--wazuh-rule FILE        Wazuh rule file
--suricata-rule FILE     Suricata rule file
--online                 Enable online validation (VirusTotal, etc.)
--hunt                   Enable hunt mode
--output FORMAT          Output format (json, table, csv)
--verbose                Verbose output
```

## CI/CD Integration

```yaml
# .github/workflows/detection-validation.yml
- name: Validate Sigma Rules
  run: |
    python tools/detection-validator/validate.py --rules-dir detections/sigma/ --backend splunk --output json > validation-results.json
```

## Architecture

- `SigmaValidator`: Uses sigma-cli/pySigma for Sigma rule compilation and validation
- `WazuhValidator`: Uses wazuh-logtest for rule syntax and log testing
- `SuricataValidator`: Uses suricata -T for rule syntax validation
- `ValidationResult`: Dataclass with rule_id, status, errors, warnings, compiled_query, test_results