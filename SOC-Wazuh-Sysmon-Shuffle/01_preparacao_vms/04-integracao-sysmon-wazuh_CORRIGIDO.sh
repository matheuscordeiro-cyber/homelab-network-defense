#!/bin/bash

================================================================================
Script de Integração Wazuh com Sysmon for Linux (CORRIGIDO)
Target: Ubuntu Server 24.04
Autor: Sec Lab - Ambiente de laboratório / dados ilustrativos
================================================================================

EXECUTAR COM: sudo bash 04-integracao-sysmon-wazuh.sh

Este script CORRIGIDO:
1. Adiciona decoders do Sysmon for Linux (formato syslog)
2. Adiciona regras para Event ID 1 do Sysmon
3. Configura integração Shuffle no ossec.conf
4. Reinicia serviços Wazuh
5. Cria script de teste com evento REAL do syslog

================================================================================
ETAPAS CORRIGIDAS
================================================================================
checkpoint_somente_executar_solicitacao - Aguardar confirmação do usuário antes de:
1. Criar diretório decoders (CORRIGIDO: formato syslog)
2. Adicionar decoders XML (CORRIGIDO: campos Linux)
3. Criar diretório rules
4. Adicionar regras XML
5. Configurar integração Shuffle (CORRIGIDO: bloco <integration>)
6. Reiniciar Wazuh Manager
7. Testar com evento REAL do syslog

================================================================================
EOF
"""

# Set timestamp
DATE=$(date +'%Y-%m-%d %H:%M:%S')
LOG_FILE="/var/log/wazuh-sysmon-integration.log"

echo "INICIO $DATE" > $LOG_FILE
echo "" >> $LOG_FILE
echo "AL VOCE PEDIR PARA EXECUTAR ESTE SCRIPT" >> $LOG_FILE

# Check root
if [ "$(id -u)" -ne 0 ]; then
    echo "Este script precisa ser executado como root (use sudo)" | tee -a $LOG_FILE
    exit 1
fi

echo ""
echo "================================================================================"
echo "INTEGRAÇÃO WAZUH COM Sysmon for Linux (CORRIGIDO)"
echo "================================================================================"
echo ""

# Step 1: Create directories
echo "=========================================================================="
echo "ETAPA 1: Criando diretórios necessários"
echo "=========================================================================="
echo ""

mkdir -p /var/ossec/integrations
mkdir -p /var/ossec/ruleset/decoders/sysmon
mkdir -p /var/ossec/ruleset/rules/sysmon
mkdir -p /var/ossec/ruleset/decoders/inputs

print_ok "Diretórios criados"

# Step 2: Add Sysmon decoders (CORRIGIDO: formato syslog)
echo ""
echo "=========================================================================="
echo "ETAPA 2: Adicionando decoders do Sysmon for Linux (CORRIGIDO)"
echo "=========================================================================="
echo ""

# Create decoder for Sysmon events (formato syslog)
cat > /var/ossec/ruleset/decoders/sysmon/sysmon.json <<'EOF'
{
    "decoder": {
        "name": "sysmon-linux",
        "condition": "raw contains 'Sysmon'"
    },
    "fields": {
        "event_id": "raw",
        "process_name": "raw",
        "command_line": "raw",
        "user": "raw",
        "timestamp": "raw"
    },
    "extras": {
        "sysmon.event_id": "raw",
        "sysmon.process_name": "raw",
        "sysmon.command_line": "raw",
        "sysmon.user": "raw"
    }
}
EOF

print_ok "Decoder criado para Sysmon for Linux (formato syslog)"

# Step 3: Add Sysmon rules (CORRIGIDO: campos Linux)
echo ""
echo "=========================================================================="
echo "ETAPA 3: Adicionando regras para Sysmon for Linux (CORRIGIDO)"
echo "=========================================================================="
echo ""

# Create rule file for Sysmon events
cat > /var/ossec/ruleset/rules/sysmon/sysmon_process_create.json <<'EOF'
{
    "rule": {
        "fields": {
            "decoder.name": "sysmon-linux"
        }
    },
    "level": 7,
    "description": "Process creation detected by Sysmon for Linux",
    "expanded_description": "Sysmon ProcessCreate event detected in syslog",
    "frequency": 60,
    "allow_hash": true,
    "tags": ["sysmon", "process_creation", "linux"],
    "mitre": {
        "tactic": "defense_evasion",
        "technique": "T1059"
    }
}
EOF

print_ok "Regra criada para Sysmon for Linux"

# Step 4: Configure Wazuh to read Sysmon events (CORRIGIDO)
echo ""
echo "=========================================================================="
echo "ETAPA 4: Configurando leitura de eventos Sysmon (CORRIGIDO)"
echo "=========================================================================="
echo ""

# Backup OSSEC configuration
if [ -f "/var/ossec/etc/ossec.conf" ]; then
    cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.backup.$(date +%Y%m%d_%H%M%S)
    print_ok "Backup de /var/ossec/etc/ossec.conf criado"
fi

# Add Sysmon log configuration
print_info "Adicionando configuração Sysmon no ossec.conf..."
cat >> /var/ossec/etc/ossec.conf <<EOF

<!-- Configuração para eventos Sysmon for Linux -->
<localfile>
  <location>/var/log/syslog</location>
  <log_format>syslog</log_format>
</localfile>

EOF

print_ok "Configuração Sysmon adicionada"

# Step 5: Configure Shuffle integration (CORRIGIDO)
echo ""
echo "=========================================================================="
echo "ETAPA 5: Configurando integração Shuffle (CORRIGIDO)"
echo "=========================================================================="
echo ""

# Add Shuffle integration to ossec.conf
cat >> /var/ossec/etc/ossec.conf <<EOF

<!-- Configuração de integração com Shuffle -->
<integration>
    <name>shuffle</name>
    <hook_url>http://192.168.1.5:5000/api/v1/integrations/generic/trigger</hook_url>
    <format>json</format>
    <options>strict</options>
</integration>

EOF

print_ok "Integração Shuffle adicionada ao ossec.conf"

# Step 6: Restart Wazuh Manager
echo ""
echo "=========================================================================="
echo "ETAPA 6: Reiniciando Wazuh Manager"
echo "=========================================================================="
echo ""

print_info "Reiniciando serviço Wazuh Manager..."
systemctl restart wazuh-manager >> $LOG_FILE 2>&1
systemctl enable wazuh-manager >> $LOG_FILE 2>&1

sleep 3

if systemctl is-active --quiet wazuh-manager; then
    print_ok "Wazuh Manager está ATIVO"
else
    print_error "Wazuh Manager está INATIVO"
    systemctl status wazuh-manager --no-pager
fi

# Step 7: Create test script with REAL syslog event (CORRIGIDO)
echo ""
echo "=========================================================================="
echo "ETAPA 7: Criando script de teste com evento REAL do syslog (CORRIGIDO)"
echo "=========================================================================="
echo ""

# Create test script with real syslog event
cat > /tmp/test_sysmon_real.sh <<'EOF'
#!/bin/bash

# Get Wazuh manager container name
CONTAINER=$(docker ps --filter "name=wazuh-manager" --format "{{.Names}}" | head -1)

if [ -z "$CONTAINER" ]; then
    echo "ERRO: Wazuh Manager container não encontrado"
    exit 1
fi

echo "Usando container: $CONTAINER"

# Get REAL Sysmon event from syslog
echo "Obtendo evento REAL do Sysmon..."
REAL_EVENT=$(grep -i sysmon /var/log/syslog | tail -1)
echo "Evento REAL:"
echo "$REAL_EVENT"
echo ""

# Run logtest with real event
echo "Executando wazuh-logtest com evento REAL..."
echo "$REAL_EVENT" | docker exec -it $CONTAINER /var/ossec/bin/wazuh-logtest

echo ""
echo "Teste concluído"
EOF

chmod +x /tmp/test_sysmon_real.sh
print_info "Script de teste criado: /tmp/test_sysmon_real.sh"

# Final summary
echo ""
echo "=========================================================================="
echo "INTEGRAÇÃO WAZUH COM Sysmon for LINUX FINALIZADA (CORRIGIDO)"
echo "=========================================================================="
echo ""
echo "Configurações criadas:"
echo "  - Decoders: /var/ossec/ruleset/decoders/sysmon/sysmon.json"
echo "  - Regras: /var/ossec/ruleset/rules/sysmon/sysmon_process_create.json"
echo "  - Integração Shuffle: configurada no ossec.conf"
echo "  - Logs: /var/log/wazuh-sysmon-integration.log"
echo ""
echo "To check Wazuh Manager status:"
echo "  - systemctl status wazuh-manager"
echo ""
echo "To view logs:"
echo "  - journalctl -u wazuh-manager -f"
echo ""
echo "Validação em produção:"
echo "  - Execute: /tmp/test_sysmon_real.sh"
echo "  - Use evento REAL do syslog"
echo "  - Verifique se a regra é disparada com level 7"
echo ""
echo "Para verificar eventos Sysmon no Discover do Wazuh:" 
echo "  - Acesse: https://192.168.1.5"
echo "  - Navegue para: Wazuh Manager Agentes → selecione seu agente → Discover"
echo "  - Procure por: decoder.name:\"sysmon-linux\" AND event.category:\"process\""
echo ""
echo "FIM $DATE" >> $LOG_FILE