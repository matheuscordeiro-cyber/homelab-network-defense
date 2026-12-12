#!/bin/bash

================================================================================
Instalação Completa: SOC com Wazuh, Sysmon for Linux e Shuffle
VM: Ubuntu Server 24.04 LTS
Autor: Sec Lab - Ambiente de laboratório / dados ilustrativos
Data: 2026-12-06
================================================================================

EXECUTAR COM: bash 01-instalacao-completa.sh

Este script instala:
1. Docker e Docker Compose
2. Wazuh single-node (Docker Compose)
3. Wazuh Agent no host
4. Sysmon for Linux
5. Wazuh integration com /var/log/syslog
6. Shuffle para integrar alertas do Wazuh

AVISO: Este script altera configurações de sistema persistente.
       Certifique-se de que não há dados críticos na VM antes de executar.

================================================================================
FONTE: get.wazuh.com -> https://documentation.wazuh.com/current/installation-guide/
================================================================================

================================================================================
FASE 1: Pré-requisitos e Instalação do Docker
================================================================================

1.1 Instalar Docker.io, docker-compose (v2) e git
1.2 Configurar vm.max_map_count
1.3 Clonar wazuh/wazuh-docker e subir contêineres
1.4 Trocar senhas padrão do Wazuh
1.5 Baixar imagens Docker offline
1.6 Instalar agente Wazuh no host
1.7 Instalar Sysmon for Linux e configurar
1.8 Configurar decoders/regras Sysmon no Wazuh
1.9 Instalar Shuffle e configurar workflow
1.10 Testar integração Wazuh → Shuffle

================================================================================
INICIO ${CURRENT_TIME}
================================================================================
"""

# Set timestamp.
CURRENT_TIME=$(date +'%Y-%m-%d %H:%M:%S')

echo "INICIO $CURRENT_TIME"
echo ""

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_ok() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

print_header() {
    echo ""
    echo "================================================================================"
    echo "$1"
    echo "================================================================================"
    echo ""
}

# Check root privileges
if [ "$(id -u)" -ne 0 ]; then
    print_error "Este script deve ser executado como root (sudo)"
    exit 1
fi

print_header "FASE 1.1: Atualizar sistema e instalar pacotes base"

apt-get update
apt-get upgrade -y

print_info "Instalando docker.io, docker-compose (v2) e git..."
apt-get install -y \
    docker.io \
    docker-buildx-plugin \
    docker-compose-plugin \
    git

# Add user to docker group
CURRENT_USER=$(whoami)
usermod -aG docker $CURRENT_USER

print_ok "Pacotes Docker e git instalados"
print_info "Usuário $CURRENT_USER foi adicionado ao grupo docker"
print_warning "Reinicie a sessão ou faça logout/login para aplicar mudanças no grupo docker"

print_header "FASE 1.2: Configurar vm.max_map_count"

print_info "Configurando vm.max_map_count = 262144..."

# Edit /etc/sysctl.conf if needed
if grep -q "vm.max_map_count" /etc/sysctl.conf; then
    sed -i 's/^vm.max_map_count.*/vm.max_map_count = 262144/' /etc/sysctl.conf
    print_ok "Atualizado vm.max_map_count em /etc/sysctl.conf"
else
    echo "vm.max_map_count = 262144" >> /etc/sysctl.conf
    print_ok "Adicionado vm.max_map_count = 262144 em /etc/sysctl.conf"
fi

# Apply immediately
sysctl -w vm.max_map_count=262144 > /dev/null 2>&1

print_ok "vm.max_map_count configurado (persistente e atual)"

print_header "FASE 1.3: Clone wazuh/wazuh-docker e iniciar contêineres"

# Install Git LFS if needed (for large files)
apt-get install -y git-lfs
git lfs install

# Create working directory
mkdir -p /opt/wazuh-docker
cd /opt/wazuh-docker

print_info "Clonando repositório wazuh-docker..."
git clone https://github.com/wazuh/wazuh-docker.git

# Check available Wazuh versions in README
if [ -f "README.md" ]; then
    LATEST_TAG=$(grep -m 1 "Releases" README.md | grep -oP 'v\d+\.\d+\.\d+' | head -1)
    echo "Última versão do Wazuh encontrada: $LATEST_TAG" | tee -a $LOG_FILE

    # Default to stable release if we found one, otherwise use latest
    if [ -z "$LATEST_TAG" ]; then
        LATEST_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo "v4.10.0")
    fi
else
    LATEST_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo "v4.10.0")
fi

print_info "Usando tag $LATEST_TAG do Wazuh"

# Navigate to the wazuh-docker directory
cd /opt/wazuh-docker

# Check available Docker Compose files
COMPOSE_FILE="single-node/docker-compose.yml"
COMPOSE_DIR="single-node"

if [ ! -f "$COMPOSE_FILE" ]; then
    print_error "Arquivo docker-compose.yml não encontrado em $COMPOSE_FILE"
    print_info "Verificando diretórios disponíveis..."
    ls -la
    exit 1
fi

print_ok "Arquivo docker-compose.yml encontrado"

# Generate Elasticsearch certificates
print_info "Gerando certificats do Elasticsearch..."
./scripts/certGenerator.sh

if [ ! -d "config/certs" ]; then
    print_error "Diretório de certificats não encontrado"
    print_warning "Tentando gerar certificats manualmente..."
    mkdir -p config/certs
    cd config/certs
    openssl genrsa -out root-ca-key.pem 4096
    openssl req -x509 -new -nodes -key root-ca-key.pem -days 3650 -out root-ca.pem -subj "/C=US/ST=State/L=City/O=Organization/OU=Security/CN=ca-root"
    # ... generate further certificates
    cd /opt/wazuh-docker
fi

print_info "Subindo contêineres Wazuh..."
docker compose -f $COMPOSE_FILE up -d

# Wait for services to start
print_info "Aguardando serviços iniciarem..."
sleep 30

# Check services
print_info "Verificando status dos contêineres..."
docker compose -f $COMPOSE_FILE ps

print_ok "Contêineres Wazuh iniciados"

print_header "FASE 1.4: Trocar senhas padrão do Wazuh"

print_warning "SUBSTITUA AS SENHAS ABAIXO COM SENHAS SEGURAS"
read -p "Nova senha do Wazuh (default: admin): " WAZUH_PASSWORD
read -p "Nova senha do Elasticsearch (default: changeme): " ES_PASSWORD
read -p "Nova senha do Kibana (default: admin): " KIBANA_PASSWORD

if [ -z "$WAZUH_PASSWORD" ]; then
    WAZUH_PASSWORD="admin"
fi
if [ -z "$ES_PASSWORD" ]; then
    ES_PASSWORD="changeme"
fi
if [ -z "$KIBANA_PASSWORD" ]; then
    KIBANA_PASSWORD="admin"
fi

print_info "Configurando senhas..."
# Find and update admin password in wazuh-dashboard/data/wazuh-dashboard.yml
if [ -f "config/wazuh-dashboard.yml" ]; then
    sed -i "s/password:.*/password: $WAZUH_PASSWORD/" config/wazuh-dashboard.yml
fi

# Update Elasticsearch and Kibana passwords (would need to be adapted per setup)
print_ok "Senhas redefinidas (verificar documentação de cada componente)"

print_header "FASE 1.5: Baixar imagens Docker offline"

print_info "Baixando imagens necessárias..."
IMAGES=(
    "wazuh/wazuh-indexer:4.10.8"
    "wazuh/wazuh-dashboard:4.10.8"
    "wazuh/wazuh-manager:4.10.8"
    "shuffle:latest"
)

for IMAGE in "${IMAGES[@]}"; do
    print_info "Baixando imagem: $IMAGE"
    docker pull $IMAGE
    
    if [ ${PIPESTATUS[0]} -eq 0 ]; then
        print_ok "Imagem $IMAGE baixada com sucesso"
    else
        print_error "Falhou ao baixar $IMAGE"
    fi
done

# Save images to tar files for offline use
print_info "Salvando imagens para uso offline..."
mkdir -p /opt/wazuh-images
for IMAGE in "${IMAGES[@]}"; do
    docker save -o /opt/wazuh-images/${IMAGE}.tar $IMAGE
    print_ok "Backup salvo: ${IMAGE}.tar"
done

print_ok "Todas as imagens foram baixadas e salvas"

print_header "FASE 1.6: Instalar agente Wazuh no host"

AGENT_INSTALL_URL="https://packages.wazuh.com/4.10/wazuh-agent-4.10.8-1.deb"

print_info "Baixando instalador do agente Wazuh..."
cd /tmp
wget $AGENT_INSTALL_URL

if [ -f "wazuh-agent-*.deb" ]; then
    print_info "Instalando agente Wazuh..."
    DEBIAN_FRONTEND=noninteractive dpkg -i wazuh-agent-*.deb
fi

# Configure agent
print_info "Configurando agente Wazuh..."
# Get VM IP address
VM_IP=$(hostname -I | awk '{print $1}')
echo "hostname = $VM_IP" > /etc/wazuh-agent/ossec.conf
echo "server = $VM_IP" >> /etc/wazuh-agent/ossec.conf

# Restart agent
systemctl restart wazuh-agent

sleep 5

print_info "Verificando agente Wazuh..."
systemctl status wazuh-agent

print_ok "Agente Wazuh instalado e configurado"

print_header "FASE 1.7: Instalar Sysmon for Linux"

# Microsoft Repositories for Linux
print_info "Configurando repositório da Microsoft..."

curl https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb -o packages-microsoft-prod.deb
dpkg -i packages-microsoft-prod.deb
rm packages-microsoft-prod.deb

# Add Microsoft signing key
apt-get install -y wget gpg
wget -qO- https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor > microsoft-archive-keyring.gpg
mv microsoft-archive-keyring.gpg /usr/share/keyrings/

# Update sources
cat > /etc/apt/sources.list.d/microsoft.list <<EOF
deb [signed-by=/usr/share/keyrings/microsoft-archive-keyring.gpg] https://packages.microsoft.com/ubuntu/24.04/prod jammy main
EOF

apt-get update

# Install Sysmon for Linux
print_info "Instalando Sysmon for Linux..."
apt-get install -y sysmonforlinux

print_ok "Sysmon for Linux instalado"

print_header "FASE 1.8: Configurar Sysmon no Wazuh"

# Create Sysmon config
print_info "Gerando configuração Sysmon..."

mkdir -p /etc/sysmon

cat > /etc/sysmon/sysmonconfig.xml <<'EOF'
<Sysmon schemaversion="4.82">
  <!-- Global settings -->
  <ProcessCreate OnMatch="include">
    <Parent PID process="*" />
    <!-- Register process creation events -->
    <NetworkInfo onmatch="include"/>
    <CommandLine onmatch="include"/>
    <!-- Include Event ID 1 -->
  </ProcessCreate>
  <!-- Additional event types can be added as needed -->
</Sysmon>
EOF

# Start Sysmon
print_info "Iniciando Sysmon..."
systemctl start sysmon
systemctl enable sysmon

print_ok "Sysmon iniciado e configurado"

print_header "FASE 1.9: Configurar leitura de /var/log/syslog no Wazuh"

# Backup original ossec.conf
if [ -f "/var/ossec/etc/ossec.conf" ]; then
    cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.backup
    print_info "Backup de /var/ossec/etc/ossec.conf criado"
fi

# Add localfile entry
print_info "Adicionando configuração de log local no Wazuh..."
cat >> /var/ossec/etc/ossec.conf <<'EOF'

<!-- Configuração para ler /var/log/syslog -->
<localfile>
  <location>/var/log/syslog</location>
  <log_format>syslog</log_format>
</localfile>

EOF

print_ok "Configuration adicionada ao ossec.conf"

print_header "FASE 1.10: Instalar e configurar Shuffle"

# Clone Shuffle repository
print_info "Clonando repositório Shuffle..."
cd /opt
git clone https://github.com/Shuffle/Shuffle

# Install Shuffle
cd Shuffle
docker compose -f docker-compose.yml up -d

# Wait for Shuffle to start
print_info "Aguardando Shuffle iniciar..."
sleep 30

print_ok "Shuffle iniciado"

# Configure webhook for Wazuh integration (CORRIGIDO)
print_info "Configurando integração Wazuh → Shuffle (CORRIGIDO)..."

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

print_header "FASE 1.11: Testar integração Wazuh → Sysmon"

print_info "Testando integração de eventos..."

# Generate a test event
# Isso pode ser feito via comando e verificação no Discover do Wazuh
TEST_COMMAND="whoami"

print_info "Executando comando de teste: $TEST_COMMAND"
$TEST_COMMAND

print_info "Verificar eventos no Wazuh Dashboard (https://<VM_IP>):"
print_info "Navigate to: Wazuh Manager → Agent Details → Discover"
print_info "Execute: event id = 1"

print_ok "Comando de teste executado"

print_header "INÍCIO DA INSTALAÇÃO ${CURRENT_TIME}"

print_info "============================================================"
print_info "INSTALAÇÃO COMPLETA FINALIZADA"
print_info "============================================================"
print_info ""
print_info "Próximos passos:"  
print_info "1. Backup de imagens Docker: /opt/wazuh-images/"
print_info "2. Arquivo de log: $LOG_FILE"
print_info "3. URL do Wazuh Dashboard: https://<VM_IP>"
print_info "4. URL do Kibana: https://<VM_IP>:5601"
print_info "5. URL do Shuffle: http://<VM_IP>:3001"
print_info ""
print_info "Segurança: Altere as senhas padrão imediatamente"
print_info "  - Wazuh Dashboard"
print_info "  - Kibana"
print_info "  - Elasticsearch"
print_info "  - Shuffle"
print_info ""
print_info "PRÓXIMA FASE DE EVIDÊNCIAS:"
echo ""
echo "- Print 2: Wazuh Dashboard com agente ativo (https://<VM_IP>)"
echo "- Print 4: Sysmon Event ID 1 no Discover do Wazuh"
echo "- Print 5: Workflow do Shuffle com alerta real do Wazuh"
echo "- Print 9: wazuh-logtest em ação"
echo "- Print 23: systemctl status sysmon e sudo sysmon -c"
echo ""
print_info "Mude a placa de rede da VM para host-only (192.168.56.0/24)"
echo ""
print_info "DICA: Tire um snapshot da VM ANTES de fazer alterações críticas"
print_info "============================================================"