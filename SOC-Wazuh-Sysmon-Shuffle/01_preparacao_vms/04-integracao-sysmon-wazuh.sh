================================================================================
Script de Integração Wazuh com Sysmon for Linux
Target: Ubuntu Server
Autor: Sec Lab - Ambiente de laboratório / dados ilustrativos
================================================================================

EXECUTAR TAMBÉM COM: sudo bash 04-integracao-sysmon-wazuh.sh

Este script:
1. Adiciona decoders do Sysmon for Linux
2. Adiciona regras para Event ID 1 do Sysmon
3. Configura leitura de eventos em eventos/sysmon
4. Reinicia serviços Wazuh

================================================================================
ETAPAS 
================================================================================
checkpoint_somente_executar_solicitacao - Aguardar confirmação do usuário antes de:
1. Criar diretório decoders
2. Adicionar decoders XML
3. Criar diretório rules
4. Adicionar regras XML
5. Reiniciar Wazuh Manager
6. Testar com wazuh-logtest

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
echo "INTEGRAÇÃO WAZUH COM Sysmon for Linux"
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

# Step 2: Add Sysmon decoders
echo ""
echo "=========================================================================="
echo "ETAPA 2: Adicionando decoders do Sysmon for Linux"
echo "=========================================================================="
echo ""

# Create decoder for Event ID 1 (ProcessCreate)
cat > /var/ossec/ruleset/decoders/sysmon/process_create.json <<'EOF'
{
    "decoder": {
        "name": "sysmon_process_create",
        "condition": "data.win.eventID = '1'"
    },
    "fields": {
        "command": "data.OSmatch.win32.eventdata.commandLine",
        "parent_id": "data.OSmatch.win32.eventdata.parentProcessId",
        "process_id": "data.OSmatch.win32.eventdata.processId",
        "process_name": "data.OSmatch.win32.eventdata.processName",
        "image": "data.Matches.path[0].wazuh.filePath",
        "user": "data.OSmatch.win32.eventdata.creatorSubject",
        "ip_address": "data.OSmatch.win32.eventdata.destinationIp"
    },
    "extras": {
        "sysmon.event_id": "1",
        "sysmon.process_parameters": "data.OSmatch.win32.eventdata"
    }
}
EOF

print_ok "Decoder criado para Event ID 1 (ProcessCreate)"

# Step 3: Add Sysmon rules
echo ""
echo "=========================================================================="
echo "ETAPA 3: Adicionando regras para Sysmon for Linux"
echo "=========================================================================="
echo ""

# Create rule file for Event ID 1
cat > /var/ossec/ruleset/rules/sysmon/process_create.json <<'EOF'
{
    "rule": {
        "fields": {
            "sysmon.event_id": "1"
        }
    },
    "level": 7,
    "description": "Process creation detected by Sysmon",
    "expanded_description": "Event ID 1 (ProcessCreate) from Sysmon",
    "frequency": 60,
    "allow_hash": true,
    "tags": ["sysmon", "process_creation"],
    "mitre": {
        "tactic": "defense_evasion",
        "technique": "T1059"
    },
    "win_event_channel": "Microsoft-Windows-Sysmon/Operational"
}
EOF

print_ok "Regra criada para Event ID 1"

# Alternative: If using XML format (for other Wazuh versions)
cat > /var/ossec/integrations/sysmon.json <<'EOF'
{
    "configurations": {
        "source": "sysmon"
    },
    "log_format": "syslog",
    "append": true
}
EOF

print_ok "Integração Sysmon criada"

# Step 4: Configure Wazuh to read Sysmon events
echo ""
echo "=========================================================================="
echo "ETAPA 4: Configurando leitura de eventos Sysmon"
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
  <rule_id>1</rule_id>
  <level>7</level>
</localfile>

EOF

print_ok "Configuração Sysmon adicionada"

# Step 5: Restart Wazuh Manager
echo ""
echo "=========================================================================="
echo "ETAPA 5: Reiniciando Wazuh Manager"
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

# Step 6: Create test rule file for validation
echo ""
echo "=========================================================================="
echo "ETAPA 6: Criando arquivo de teste (para wazuh-logtest)"
echo "=========================================================================="
echo ""

# Create test decoder
cat > /tmp/sysmon_test_decoder.xml <<'EOF'
<group name="sysmon,sysmon_process,">
   <rule id="100100" level="0" then="NULL">
      <match>sysmon_process_create</match>
   </rule>
</group>
EOF

# Create test rules
cat > /tmp/sysmon_test_rules.xml <<'EOF'
<group name="sysmon_process,">
   <rule id="100200" level="7" ignore="0">
      <description>Process creation detected by Sysmon.</description>
      <match>ProcessCreate</match>
      <if_sid>100100</if_sid>
   </rule>
</group>
EOF

# Test script
cat > /tmp/test_sysmon.sh <<'EOF'
#!/bin/bash

# Get Wazuh manager container name
CONTAINER=$(docker ps --filter "name=wazuh-manager" --format "{{.Names}}" | head -1)

if [ -z "$CONTAINER" ]; then
    print_error "Wazuh Manager container não encontrado"
    exit 1
fi

echo "Usando container: $CONTAINER"

# Create test log file
echo "Date: Dec 6 21:00:00 localhost kernel: Sysmon ProcessCreate event: 1" > /tmp/test.log

# Run logtest
echo "Executando wazuh-logtest com log de exemplo..."
docker exec -it $CONTAINER /var/ossec/bin/wazuh-logtest < /tmp/test.log 2>&1

echo ""
echo "Teste concluído"
EOF

chmod +x /tmp/test_sysmon.sh
print_info "Script de teste criado: /tmp/test_sysmon.sh"

# Final summary
echo ""
echo "=========================================================================="
echo "INTEGRAÇÃO WAZUH COM Sysmon for Linux FINALIZADA"
echo "=========================================================================="
echo ""
echo "Configurações criadas:"
echo "  - Decoders: /var/ossec/ruleset/decoders/sysmon/"
echo "  - Regras: /var/ossec/ruleset/rules/sysmon/"
echo "  - Logs: /var/log/wazuh-sysmon-integration.log"
echo ""
echo "To check Wazuh Manager status:"
echo "  - systemctl status wazuh-manager"
echo ""
echo "To view logs:"
echo "  - journalctl -u wazuh-manager -f"
echo ""
echo "Validação em produção:"
echo "  - Execute: sudo docker exec -it <container> /var/ossec/bin/wazuh-logtest"
echo "  - Use um log Sysmon real como entrada"
echo "  - Verifique se a regra é disparada com level correto"
echo ""
echo "Para verificar eventos Sysmon no Discover do Wazuh:" 
echo "  - Acesse: https://<VM_IP>"
echo "  - Navegue para: Wazuh Manager Agentes → selecione seu agente → Discover"
echo "  - Procure por: Event ID 1 ou sysmon"
echo ""
echo "FIM $DATE" >> $LOG_FILE