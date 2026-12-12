# Caldera Adversary Emulation

Estrutura para emulação de adversários completos usando MITRE Caldera.

## Estrutura
```
attack-simulations/caldera/
├── adversaries/               # Perfis de adversários (JSON)
│   ├── apt29.json            # APT29 / Cozy Bear
│   ├── apt41.json            # APT41 / Double Dragon
│   ├── fin7.json             # FIN7 / Carbanak
│   ├── ransomware-generic.json # Ransomware genérico
│   └── insider-threat.json   # Insider malicioso
├── abilities/                 # Habilidades customizadas (YAML)
│   ├── discovery/
│   ├── credential-access/
│   ├── lateral-movement/
│   ├── collection/
│   ├── exfiltration/
│   └── impact/
├── planners/                  # Planners customizados
│   ├── batch.yml             # Execução em lote
│   ├── atomic.yml            # Um por vez
│   └── adaptive.yml          # Adaptativo baseado em detecções
├── execution/
│   ├── deploy-caldera.sh     # Deploy via Docker Compose
│   ├── run-adversary.sh      # Executar perfil
│   └── cleanup.sh            # Limpeza pós-execução
├── validation/
│   ├── validate-campaign.py  # Validar detecções da campanha
│   └── compare-baseline.py   # Comparar com baseline
└── README.md
```

## Adversários Pré-definidos

### APT29 (Cozy Bear) - Espionagem
```json
{
  "name": "APT29",
  "description": "Russian SVR - Espionagem de longo prazo, stealth, credenciais válidas",
  "atomic_ordering": [
    "T1071.001",  # Web Protocols (C2)
    "T1059.001",  # PowerShell
    "T1003.001",  # LSASS Memory
    "T1021.004",  # Pass the Hash
    "T1083",      # File Discovery
    "T1005",      # Data from Local System
    "T1041"       # Exfiltration Over C2 Channel
  ],
  "objective": "Persistent access + data exfiltration without detection",
  "duration": "weeks-months",
  "stealth": "high"
}
```

### Ransomware Genérico - Impacto Financeiro
```json
{
  "name": "Ransomware-Generic",
  "description": "Ransomware-as-a-Service típico - velocidade, criptografia, extorsão",
  "atomic_ordering": [
    "T1566.001",  # Phishing
    "T1059.001",  # PowerShell
    "T1003.001",  # LSASS
    "T1021.002",  # SMB Lateral
    "T1486",      # Encrypt Data
    "T1490",      # Inhibit Recovery
    "T1489"       # Service Stop
  ],
  "objective": "Maximum encryption in minimum time",
  "duration": "hours",
  "stealth": "low"
}
```

## Execução

```bash
# Deploy Caldera stack
./deploy-caldera.sh --profile apt29 --duration 4h

# Executar adversário específico
./run-adversary.sh --adversary apt29 --planner atomic --dry-run
./run-adversary.sh --adversary apt29 --planner atomic

# Executar com planner adaptativo (reage a detecções)
./run-adversary.sh --adversary fin7 --planner adaptive

# Validar detecções pós-campanha
python validate-campaign.py --adversary apt29 --timerange 6h --output reports/apt29-validation.html
```

## Planner Adaptativo

O planner `adaptive` modifica o comportamento baseado em detecções:

```yaml
# planners/adaptive.yml
adaptations:
  - trigger: "detection_rule_fired"
    condition: "rule_id in ['sigma_lsass_dump', 'wazuh_credential_dumping']"
    action: "skip_credential_access_phase"
    reason: "Credential dumping detected - adversary would pivot"
  
  - trigger: "no_detection_after_5min"
    condition: "phase == 'lateral_movement'"
    action: "escalate_to_noisier_technique"
    reason: "Defenders not detecting - adversary gets bold"
```

## Métricas de Campanha

| Métrica | Descrição |
|---------|-----------|
| **Time to First Detection** | Tempo até primeiro alerta |
| **Detection Coverage %** | % de técnicas detectadas |
| **Mean Time to Detect (MTTD)** | Tempo médio por técnica |
| **Blind Spots** | Técnicas executadas sem alerta |
| **False Positive Impact** | Alertas legítimos durante campanha |

## Integração com Runbooks

Cada técnica executada mapeia para runbook:
- T1003.001 → RB-002 (Credential Theft)
- T1021.002 → RB-003 (Lateral Movement)
- T1486 → RB-001 (Ransomware)

## Segurança

- **Apenas ambiente de lab isolado**
- C2 simulado (HTTP/HTTPS/DNS local, sem internet)
- Payloads harmlessos (comandos `whoami`, `ipconfig`, arquivos de teste)
- Exfiltração simulada → arquivo local, não rede externa
- Cleanup automático pós-execução

## Referências
- MITRE Caldera: https://github.com/mitre/caldera
- Adversary Emulation Library: https://github.com/center-for-threat-informed-defense/adversary_emulation_library
- ATT&CK Evaluations: https://attackevals.mitre.org/