# Atomic Red Team Simulations

Estrutura para execução controlada de testes de detecção usando Atomic Red Team.

## Estrutura
```
attack-simulations/atomic-red-team/
├── atomics/                    # Testes atômicos organizados por técnica MITRE
│   ├── T1003/                 # OS Credential Dumping
│   ├── T1021/                 # Remote Services
│   ├── T1059/                 # Command and Scripting Interpreter
│   ├── T1071/                 # Application Layer Protocol
│   ├── T1083/                 # File and Directory Discovery
│   ├── T1105/                 # Ingress Tool Transfer
│   ├── T1110/                 # Brute Force
│   ├── T1486/                 # Data Encrypted for Impact
│   ├── T1547/                 # Boot or Logon Autostart Execution
│   └── T1566/                 # Phishing
├── execution/
│   ├── run-atomic.ps1         # PowerShell executor
│   ├── run-atomic.sh          # Bash executor (Linux)
│   ├── invoke-atomictest.psm1 # Module principal
│   └── config.yaml            # Configuração de execução
├── validation/
│   ├── validate-detections.py # Valida se regras Sigma/Wazuh/Suricata dispararam
│   └── generate-report.py     # Relatório de cobertura
└── README.md
```

## Execução Segura

### Pré-requisitos
- Ambiente isolado (lab RFC1918, sem acesso produção)
- Snapshots de VM antes de cada teste
- EDR/Defender em modo "monitor only" (não bloquear)
- Logs sendo coletados (Wazuh, Sysmon, Suricata, Zeek)

### Comando Padrão
```powershell
# Windows - Teste único
.\run-atomic.ps1 -Technique T1003.001 -TestNumber 1 -DryRun
.\run-atomic.ps1 -Technique T1003.001 -TestNumber 1

# Linux - Teste único
./run-atomic.sh --technique T1003.001 --test 1 --dry-run
./run-atomic.sh --technique T1003.001 --test 1

# Execução em lote (TTP chain)
.\run-atomic.ps1 -Chain ransomware -DryRun
./run-atomic.sh --chain ransomware --dry-run
```

### Cadeias de TTP Pré-definidas
```yaml
# config.yaml
chains:
  ransomware:
    - T1566.001  # Phishing: Spearphishing Attachment
    - T1059.001  # PowerShell
    - T1003.001  # LSASS Memory
    - T1021.002  # SMB/Windows Admin Shares
    - T1486      # Data Encrypted for Impact
    - T1490      # Inhibit System Recovery
  
  credential_theft:
    - T1059.001  # PowerShell
    - T1003.001  # LSASS Memory
    - T1558.003  # Kerberoasting
    - T1021.004  # Pass the Hash
  
  lateral_movement:
    - T1021.002  # SMB
    - T1021.003  # RDP
    - T1021.004  # WinRM
    - T1021.006  # WMI
```

## Validação de Detecção

Após cada execução, validar se as regras dispararam:

```bash
# Validar regras Sigma
python validate-detections.py --technique T1003.001 --rules-dir ../../detections/sigma --timerange 10m

# Validar regras Wazuh
python validate-detections.py --technique T1003.001 --wazuh-api http://wazuh-manager:55000 --timerange 10m

# Validar regras Suricata
python validate-detections.py --technique T1003.001 --suricata-eve /var/log/suricata/eve.json --timerange 10m

# Relatório consolidado
python generate-report.py --technique T1003.001 --output reports/T1003.001-validation.html
```

## Métricas de Cobertura

| Métrica | Target |
|---------|--------|
| **Atomic Coverage** | 100% das técnicas MITRE relevantes têm pelo menos 1 teste atômico |
| **Detection Coverage** | 80%+ dos testes atômicos geram alerta em < 5 min |
| **Rule Latency** | P95 < 2 min (Sigma), < 30s (Wazuh), < 10s (Suricata) |
| **False Positive Rate** | < 5% por regra em baseline de 30 dias |

## Integração CI/CD

```yaml
# .github/workflows/atomic-validation.yml
name: Atomic Detection Validation
on:
  schedule:
    - cron: '0 2 * * 1'  # Weekly Monday 2AM
  workflow_dispatch:
    inputs:
      technique:
        description: 'MITRE Technique ID (e.g., T1003.001)'
        required: false
      chain:
        description: 'TTP Chain name'
        required: false

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Setup Atomic Red Team
        run: |
          git clone https://github.com/redcanaryco/atomic-red-team.git /tmp/atomic-red-team
      - name: Run Atomic Tests
        run: |
          cd attack-simulations/atomic-red-team/execution
          if [ "${{ github.event.inputs.chain }}" ]; then
            ./run-atomic.sh --chain "${{ github.event.inputs.chain }}"
          elif [ "${{ github.event.inputs.technique }}" ]; then
            ./run-atomic.sh --technique "${{ github.event.inputs.technique }}"
          else
            ./run-atomic.sh --all
          fi
      - name: Validate Detections
        run: |
          python validate-detections.py --all --timerange 30m --output validation-report.json
      - name: Upload Report
        uses: actions/upload-artifact@v4
        with:
          name: detection-validation-report
          path: validation-report.json
```

## Segurança e Ética

- **NUNCA** execute em produção
- **SEMPRE** use `--dry-run` primeiro para ver o que será executado
- Snapshots obrigatórios antes de cada teste
- Logs de execução auditados
- Apenas técnicas de **descoberta/coleta/impacto simulado** — sem malware real, sem C2 real, sem exfiltração real
- Técnicas de "Impact" (T1486, T1490) usam arquivos de teste harmlessos (extensões .test, criptografia reversível)

## Referências
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- MITRE ATT&CK: https://attack.mitre.org/
- Detection Validation Guide: ../tools/detection-validator/README.md