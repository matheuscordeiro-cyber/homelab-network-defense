================================================================================
Script de Instalação do Agente Wazuh
Target: Ubuntu Server
Autor: Sec Lab - Ambiente de laboratório / dados ilustrativos
================================================================================

EXECUTAR TAMBÉM COM: sudo bash 02-instalar-agente-wazuh.sh

Este script:
1. Adiciona o repo maestral do Wazuh
2. Instala o pacote do agente Wazuh
3. Configura o agente para se conectar ao Wazuh Manager

================================================================================
ETAPAS
================================================================================
checkpoint_somente_executar_solicitacao - Aguardar confirmação do usuário antes de:
1. Adicionar repositório do Wazuh
2. Instalar pacote do agente Wazuh
3. Configurar hostname e server
4. Iniciar agente
5. Verificar status

================================================================================
EOF
"""

# Set timestamp
DATE=$(date +'%Y-%m-%d %H:%M:%S')
LOG_FILE="/opt/wazuh-agente-install.log"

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
echo "INSTALAÇÃO DO AGENTE WAZUH"
echo "================================================================================"
echo ""

# Get VM IP address
VM_IP=$(hostname -I | awk '{print $1}')
echo "IP da VM detectado: $VM_IP"

# Read inputs
read -p "Nome do agente (default: <VM_HOSTNAME>): " AGENT_NAME
DEFAULT_HOSTNAME=$(hostname)
if [ -z "$AGENT_NAME" ]; then
    AGENT_NAME=$DEFAULT_HOSTNAME
fi

echo ""
echo "Configuração do agente Wazuh:"
echo "  Nome do agente: $AGENT_NAME"
echo "  IP do servidor: $VM_IP"
echo "  Porta: 1514 (UDP/TCP)"
echo ""

echo "============================================================"
read -p "Deseja prosseguir? (s/N): " CONFIRM
echo "============================================================"

if [ "$CONFIRM" != "s" ] && [ "$CONFIRM" != "S" ]; then
    echo "Instalação cancelada pelo usuário" | tee -a $LOG_FILE
    exit 0
fi

# Step 1: Add Wazuh repository
echo ""
echo "=========================================================================="
echo "ETAPA 1: Adicionando repositório oficial do Wazuh"
echo "=========================================================================="
echo ""

# Create key directory
mkdir -p /usr/share/keyrings

# Download Wazuh repository key
wget -qO- https://packages.wazuh.com/key/Wazuh5.public | gpg --dearmor > /usr/share/keyrings/wazuh-archive-keyring.gpg

# Download Wazuh repository package
wget -q https://packages.wazuh.com/4.10/wazuh-repo_4.10-1_all.deb -O /tmp/wazuh-repo.deb

# Import repository package
dpkg -i /tmp/wazuh-repo.deb

# Clean up
rm /tmp/wazuh-repo.deb

echo "✓ Repositório Wazuh adicionado" | tee -a $LOG_FILE
echo "✓ Repositório Wazuh adicionado" 

# Step 2: Update package list
echo ""
echo "=========================================================================="
echo "ETAPA 2: Atualizando lista de pacotes"
echo "=========================================================================="
echo ""

apt-get update >> $LOG_FILE 2>&1
print_ok "Lista de pacotes atualizada"

# Step 3: Install Wazuh agent
echo ""
echo "=========================================================================="
echo "ETAPA 3: Instalando agente Wazuh"
echo "=========================================================================="
echo ""

print_info "Instalando pacote wazuh-agent..."
DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent >> $LOG_FILE 2>&1

if [ ${PIPESTATUS[0]} -eq 0 ]; then
    print_ok "Agente Wazuh instalado com sucesso"
else
    print_error "Falha ao instalar agente Wazuh"
    cat $LOG_FILE
    exit 1
fi

# Step 4: Configure agent
echo ""
echo "=========================================================================="
echo "ETAPA 4: Configurando agente"
echo "=========================================================================="
echo ""

read -p "IP do Wazuh Manager (default: $VM_IP): " WAZUH_MANAGER_IP
read -p "API Key do Wazuh Manager (encontre no Wazuh Dashboard): " WAZUH_API_KEY

if [ -z "$WAZUH_MANAGER_IP" ]; then
    WAZUH_MANAGER_IP=$VM_IP
fi

if [ -z "$WAZUH_API_KEY" ]; then
    print_warning "API Key não fornecida. Usando método tradicional."
fi

# Backup existing ossec.conf
if [ -f "/etc/wazuh-agent/ossec.conf" ]; then
    cp /etc/wazuh-agent/ossec.conf /etc/wazuh-agent/ossec.conf.backup.$(date +%Y%m%d_%H%M%S)
    print_ok "Backup de configuração criado"
fi

# Configure agent
print_info "Configurando agente..."
cat > /etc/wazuh-agent/ossec.conf <<EOF
<?xml version="1.0"?>
<ossec_config>
  <client>
    <server-ip>$WAZUH_MANAGER_IP</server-ip>

    <!-- Ensure the API key is verified -->
    <integration name="wazuh">
      <url>https://$WAZUH_MANAGER_IP:55000</url>
      <api_key>$WAZUH_API_KEY</api_key>
      <port>55000</port>
      <protocol>wo</protocol>
    </integration>

    <localfile>
      <location>/var/log/syslog</location>
      <log_format>syslog</log_format>
    </localfile>

    <localfile>
      <location>/var/log/auth.log</location>
      <log_format>syslog</log_format>
    </localfile>
  </client>
</ossec_config>
EOF

echo "✓ Configuração adicionada ao ossec.conf"
echo "  - Server IP: $WAZUH_MANAGER_IP"
echo "  - Local files: /var/log/syslog, /var/log/auth.log"

# Step 5: Restart agent
echo ""
echo "=========================================================================="
echo "ETAPA 5: Reiniciando agente Wazuh"
echo "=========================================================================="
echo ""

print_info "Reiniciando serviço do agente..."
systemctl restart wazuh-agent >> $LOG_FILE 2>&1
systemctl enable wazuh-agent >> $LOG_FILE 2>&1

# Check agent status
print_info "Verificando status do agente..."
sleep 2

if systemctl is-active --quiet wazuh-agent; then
    print_ok "Agente Wazuh está ATIVO"
else
    print_error "Agente Wazuh está INATIVO"
    systemctl status wazuh-agent --no-pager
    print_warning "Verifique os logs do agente: journalctl -u wazuh-agent -f"
fi

# Step 6: Verify agent on Wazuh Manager
echo ""
echo "=========================================================================="
echo "ETAPA 6: Verificando agente no Wazuh Manager"
echo "=========================================================================="
echo ""

echo "Acesse o Wazuh Dashboard e verifique se o agente aparece como 'Active'"
echo "URL: https://$VM_IP"
echo ""

# Final summary
echo "=========================================================================="
echo "INSTALAÇÃO DO AGENTE WAZUH FINALIZADA"
echo "=========================================================================="
echo ""
echo "Detalhes:"
echo "  - Agente nome: $AGENT_NAME"
echo "  - Gerenciador IP: $WAZUH_MANAGER_IP"
echo "  - Status: $(systemctl is-active wazuh-agent)"
echo "  - Configuração: /etc/wazuh-agent/ossec.conf"
echo ""
echo "Logs:"
echo "  - Agente: journalctl -u wazuh-agent -f"
echo "  - Install: $LOG_FILE"
echo ""
echo "FIM $DATE" >> $LOG_FILE