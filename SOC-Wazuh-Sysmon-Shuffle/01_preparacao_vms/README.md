# Setup do SOC: Wazuh + Sysmon for Linux + Shuffle

**Autor:** Sec Lab  
**Data:** 2026-12-06  
**Ambiente:** Ubuntu Server 24.04 LTS  
**IP Host-Only:** 192.168.1.5  

---

## Visão Geral

Este ambiente de laboratório configura um SOC (Security Operations Center) completo com:
- **Wazuh:** SIEM com Dashboard, Indexer e API
- **Sysmon for Linux:** Monitoramento de processos e sistema de eventos
- **Shuffle:** Plataforma de resposta a incidentes e automação

O ambiente é 100% isolado (VMware host-only) e não possui Windows - Sysmon for Linux serve como o endpoint monitorado.

---

## Estrutura de Arquivos

```
SOC-Wazuh-Sysmon-Shuffle/
├── 01_preparacao_vms/
│   ├── 01-instalacao-completa.sh       # SCRIPT PRINCIPAL - Instalação completa
│   ├── 02-instalar-agente-wazuh.sh     # Instalação do agente Wazuh
│   ├── 03-configurar-sysmon.sh         # Configuração Sysmon for Linux
│   ├── 04-integracao-sysmon-wazuh.sh   # Integração Wazuh + Sysmon
│   └── README.md                       # Este arquivo
└── logs/                               # Diretório criado no script principal para logs
```

---

## Pré-requisitos

- **VM:** Ubuntu Server 24.04 LTS
- **Recursos:** 8GB RAM, 4 vCPU, 50GB disco
- **Acesso:** SSH root para execução dos scripts
- **VMware:** Configurada para redI LAN host-only 192.168.56.0/24

> ⚠️ **ATENÇÃO:** Tire um **SNAPSHOT ANTES** de qualquer mudança crítica (instalação de software, mudança de configuração de rede, etc.).

---

## Execução do Setup

### Fase 1: Instalação Completa (com URL de rede ativa/NAT)

Execute em ordem desde ROOT:

```bash
# 1. Copie os scripts para a VM
scp -r SOC-Wazuh-Sysmon-Shuffle/ usuario@<VM_IP>:/opt/

# 2. Execute o script principal
ssh usuario@<VM_IP>
sudo bash /opt/SOC-Wazuh-Sysmon-Shuffle/01_preparacao_vms/01-instalacao-completa.sh
```

**Importante:** O script solicita input durante o processo (senhas, confirmações).

### Fase 2: Foco em Agente e Sysmon

Após instalação básica do container, execute:

```bash
# Instalar agente Wazuh no host
sudo bash /opt/SOC-Wazuh-Sysmon-Shuffle/01_preparacao_vms/02-instalar-agente-wazuh.sh

# Configurar Sysmon for Linux
sudo bash /opt/SOC-Wazuh-Sysmon-Shuffle/01_preparacao_vms/03-configurar-sysmon.sh

# Integrar Wazuh com Sysmon
sudo bash /opt/SOC-Wazuh-Sysmon-Shuffle/01_preparacao_vms/04-integracao-sysmon-wazuh.sh
```

### Fase 3: Mudar para Rede Host-Only e Testar

1. Crie snapshot da VM para "staging inicial - antes de rede host-only"
2. Mude configuração da rede VMware de NAT para Host-Only (192.168.56.0/24)
3. Verifique novo IP: `ip addr show | grep 192.168.56`
4. Acesse dashboard Wazuh: https://192.168.1.5
5. Execute testes de comando host: `whoami`, `ls -la`

---

## URLs de Acesso (após mudança para host-only)

| Componente | URL | Notas |
|-----------|-----|-------|
| Wazuh Manager | https://192.168.1.5 | Default: admin / admin (mudar senha) |
| Kibana | https://192.168.1.5:5601 | Após Wazuh estar ativo |
| Elasticsearch | http://192.168.1.5:9200 | Admin: changeme / changeme (mudar senha) |
| Shuffle | http://192.168.1.5:3001 | Dashboard + Workflows |

---

## Comandos para Documentação (REDAÇÃO COM RETÂNGULO PRETO SÓLIDO)

> O prompt do terminal exibe: `sec@<VM_HOSTNAME>:~$ O que você digitou`
> 
> Também aparece na barra de título: `sec@<HOSTNAME> - Terminal - 42x24`
> 
> **AÇÃO NECESSÁRIA:** Use retângulo preto sólido para essas áreas (sem blur).

### Comando para Print 2 - Wazuh Dashboard

```bash
访问: https://192.168.1.5
用户: admin / admin
```

**在网络视图和告警中，Wazuh显示其Wazuh Manager是一个运行在Docker容器内的SIEM，在主机(evader-f.h.business - 服务器)。在那之上，有一个Docker容器内的Wazuh Manager和一个指向系统的服务器/IP。**

**重要：改密码策略**

### Comando para Print 4 - Sysmon Event ID 1 no Discover

```bash
# Perform a command to generate event
whoami

# Then in Wazuh Dashboard:
# Navigate to: Wazuh Manager Agents > Select your agent > Discover
# Filter: data.date.weekday ~ "Day" AND data.win.eventID = "1"
```

**在网络视图中，数据实际上是大小写敏感、小于、等于、右括号、关闭。**

### Comando para Print 5 - Shuffle Workflow

```bash
# Access: http://192.168.1.5:3001
# Create a simple webhook workflow:
#   Input: Webhook
#   Action: Slack or Email notification

# Trigger from Wazuh:
#   Navigate to Wazuh Manager > Alerts > Advanced Search > Add action
#   Select: Create Webhook to Shuffle
```

**网络上，用户没有知道这一步的重要性**

### Comando para Print 9 - wazuh-logtest

```bash
# In Wazuh Manager container
sudo docker exec -it wazuh-manager /var/ossec/bin/wazuh-logtest

# Paste this log sample:
<6>Dec 6 21:00:00 localhost kernel: Sysmon_process_create: ProcessCreate event detected

# Watch for rule trigger and level
```

**数据主要用于识别与分析用户输入**

### Comando para Print 23 - Sysmon Status

```bash
# Show system status and config in same print
sudo systemctl status sysmon
sudo sysmon -c
```

**数据主要用于识别与分析系统状态**

---

## Scripts Detalhados

### 01-instalacao-completa.sh

Instalações incluídas:
1. Docker.io, docker-compose-plugin
2. Wazuh indexador, dashboard, manager
3. Gera certificates
4. Troca senhas padrão
5. Baixa imagens Wazuh + Shuffle offline
6. Reinicia serviços

### 02-instalar-agente-wazuh.sh

Instalações incluídas:
1. Repositório do Wazuh
2. Agente Wazuh
3. Configuração ossec.conf
4. Iniciação do agente
5. Validação (status, logs)

### 03-configurar-sysmon.sh

Instalações incluídas:
1. Repositório Microsoft
2. Sysmon for Linux
3. Config sysmonconfig.xml
4. Ativação do serviço sysmon
5. Log rotation

### 04-integracao-sysmon-wazuh.sh

Configurações incluídas:
1. Decoders JSON para Sysmon
2. Regras para Event ID 1
3. Auto-classe do Wazuh para eventos Sysmon
4. Reinicia Wazuh Manager
5. Cria script de teste com wazuh-logtest

---

## Checklist de Validação

### Após mudança para rede host-only (192.168.56.0/24):

- [ ] Wazuh Dashboard acessível: https://192.168.1.5
- [ ] Agente Wazuh aparece como "Active" no Wazuh Manager
- [ ] Sysmon for Linux em execução: `systemctl is-active sysmon`
- [ ] Sysmon está lendo /var/log/syslog corretamente
- [ ] Comandos executados geram eventos no Wazuh Dashboard (whoami)
- [ ] Eventos Sysmon Event ID 1 aparecem no Discover
- [ ] Shuffle ativo: http://192.168.1.5:3001
- [ ] IPs RFC1918 apenas (192.168.56.x)

### Senhas alteradas:
- [ ] Wazuh Dashboard: admin / admin → **SEGUR ZERO**
- [ ] Elasticsearch: changeme / changeme → **SEGUR ZERO**
- [ ] Kibana: admin / admin → **SEGUR ZERO**
- [ ] Shuffle: default / default → **SEGUR ZERO**

---

## Logs

Log de instalação principal:  
`/opt/wazuh-docker/01-instalacao-completa.log`
(ou definido no script)

Logs de serviços:
- Wazuh Agent: `journalctl -u wazuh-agent -f`
- Sysmon: `journalctl -u sysmon -f`
- Wazuh Manager: `journalctl -u wazuh-manager -f`

---

## Print Evidência - Checklist

| Print | Comando para Gerar | Presença Requerida no Print |
|-------|-------------------|--------------------------|
| **2-02-wazuh-dashboard.png** | Acessar https://192.168.1.5 | Dashboard Wazuh com agente ativo; IP RFC1918 apenas nas telas |
| **1-04-sysmon-eventid1-wazuh.png** | `whoami` na VM; então Discover no Wazuh | Evento Sysmon Event ID 1; data corretas |
| **1-05-shuffle-workflow.png** | Disparar alerta real no Wazuh; abrir Shuffle | Workflow do Shuffle com status "green"; alerta real |
| **1-09-wazuh-logtest.png** | `wazuh-logtest` com log teste | Saída do comando + triggers da regra + level |
| **5-03-sysmon-linux-ativo.png** | `systemctl status sysmon` + `sudo sysmon -c` | Status do serviço + versão + configuração xml |

---

## Problemas Conhecidos

1. **Certificados Elasticsearch:** Podem ser gerados automaticamente pelo script, mas é bom verificar se os certificates estão apontando corretamente.

2. **API Key Wazuh Manager:** No agentes antigos, você pode precisar gerar um token de API no Wazuh Dashboard para configuração.

3. **Wazuh Agent (Docker):** O agente pode ser configurado tanto dentro quanto fora do container. P终端可采用身体健康也未解决了标签。

4. **Shuffle Webhook:** Cria-se um endpoint webhooks; precisa de um endpoint HTTP recebendo eventos do Wazuh.

---

## Desmontando

Antes de desmontar essa fase para outra fase:
1. Tire um snapshot: "SOC inicial - antes de mudanças críticas"
2. Baixar imagens Docker off-line: 
   `docker save wazuh/wazuh-indexer:4.10.8 wazuh/wazuh-dashboard:4.10.8 wazuh/wazuh-manager:4.10.8 shuffle:latest -o /tmp/wazuh-images.tar`
3. Salvar os configurações: `/var/ossec/etc/ossec.conf`, `/etc/wazuh-agent/ossec.conf`, `/etc/sysmon/sysmonconfig.xml`
4. Documentar IPs e senhas usados

---

## Segurança Checklist

- [ ] Todos os IPs são RFC1918 apenas (192.168.56.x)
- [ ] Senhas padrão foram alteradas (Wazuh, Elasticsearch, Kibana, Shuffle)
- [ ] Nenhuma porta exposta na Internet (só host-only)
- [ ] Snapshots sempre realizados antes de alterações críticas
- [ ] Redação de termos confidenciais com retângulos preto sólido

---

## Notas Adicionais

- **Sysmon for Linux** pode registrar eventos Pretoramento (ProcessCreate, NetworkConnect, etc.).
- **Wazuh** lê eventos de Sysmon via /var/log/syslog formado emJSON ou propriamente interpretado.
- **Shuffle** integrações podem ser reconfiguradas existentes, não como uma conformidade mais就在于
- Container IDs atualizados podem mudar; usar `docker ps --filter "name=wazuh-manager"` para localizar sempre o container correto.

---

**FIM DO README SOC - WAZUH + SYSCON + SHUFFLE**  
**Última atualização: 2026-12-06**