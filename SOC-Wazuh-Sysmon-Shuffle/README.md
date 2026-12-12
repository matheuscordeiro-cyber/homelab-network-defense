# SOC Wazuh + Sysmon for Linux + Shuffle

## Visão Geral
Este ambiente de laboratório configura um SOC (Security Operations Center) completo com:
- **Wazuh**: SIEM com Dashboard, Indexer e API
- **Sysmon for Linux**: Monitoramento de processos e sistema de eventos
- **Shuffle**: Plataforma de resposta a incidentes e automação

O ambiente é 100% isolado (VMware host-only) e utiliza a rede **192.168.1.0/24**. Não possui Windows; Sysmon for Linux serve como o endpoint monitorado.

## Estrutura de Arquivos
```
SOC-Wazuh-Sysmon-Shuffle/
├── 01_preparacao_vms/
│   ├── 01-instalacao-completa.sh       # Script principal de instalação
│   ├── 02-instalar-agente-wazuh.sh     # Instalação do agente Wazuh
│   ├── 03-configurar-sysmon.sh         # Configuração Sysmon for Linux
│   ├── 04-integracao-sysmon-wazuh.sh   # Integração Wazuh + Sysmon
│   └── SOC_SETUP_SUMMARY.md            # Resumo executivo
└── logs/                               # Diretório para logs
```

## Pré-requisitos
- **VM**: Ubuntu Server 24.04 LTS
- **Recursos**: 8GB RAM, 4 vCPU, 50GB disco
- **Acesso**: SSH root para execução dos scripts
- **VMware**: Configurada para rede host-only **192.168.1.0/24**

> ⚠️ **ATENÇÃO**: Tire um **SNAPSHOT ANTES** de qualquer mudança crítica (instalação de software, mudança de configuração de rede, etc.).

## Execução do Setup
1. **Fase 1: Instalação Completa** (com NAT ativo)
   - Copie os scripts para a VM
   - Execute: `sudo bash 01-instalacao-completa.sh`

2. **Fase 2: Foco em Agente e Sysmon**
   - Instale o agente Wazuh: `sudo bash 02-instalar-agente-wazuh.sh`
   - Configure Sysmon: `sudo bash 03-configurar-sysmon.sh`
   - Integre Wazuh + Sysmon: `sudo bash 04-integracao-sysmon-wazuh.sh`

3. **Fase 3: Mudar para Rede Host-Only**
   - Mude a rede VMware para host-only (192.168.1.0/24)
   - Verifique o novo IP: `ip addr show | grep 192.168.1.`

## URLs de Acesso (após mudança para host-only)
| Componente       | URL                     | Notas                          |
|-------------------|-------------------------|-------------------------------|
| Wazuh Manager     | https://192.168.1.5     | Default: admin / admin         |
| Kibana            | https://192.168.1.5:5601| Após Wazuh estar ativo         |
| Elasticsearch     | http://192.168.1.5:9200 | Admin: changeme / changeme     |
| Shuffle           | http://192.168.1.5:3001 | Dashboard + Workflows          |

## Checklist de Validação
- [ ] Wazuh Dashboard acessível: https://192.168.1.5
- [ ] Agente Wazuh ativo no Wazuh Manager
- [ ] Sysmon em execução: `systemctl is-active sysmon`
- [ ] Comandos executados geram eventos no Wazuh (ex: `whoami`)
- [ ] Shuffle ativo e recebendo alertas do Wazuh
- [ ] Todos os IPs são RFC1918 (192.168.1.x)

## Segurança
- [ ] Senhas padrão alteradas em todos os componentes
- [ ] Snapshots realizados antes de alterações críticas
- [ ] Redação de dados sensíveis com retângulo preto sólido

## Logs
- Log principal: `/opt/wazuh-docker/01-instalacao-completa.log`
- Logs de serviços: `journalctl -u wazuh-agent`, `journalctl -u sysmon`, etc.

## Contato
**Autor:** Sec Lab
**Data:** 2026-12-06
