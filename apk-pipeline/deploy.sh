#!/bin/bash
# APK Detection Pipeline Deployment Script
# Run this on the EC2 instance (13.205.161.160)

set -e

echo "=========================================="
echo "APK Detection Pipeline Deployment"
echo "=========================================="

# Configuration
PIPELINE_DIR="/opt/apk-pipeline"
AWS_REGION="ap-south-1"
DYNAMODB_TABLE="pc-prod-apk-scan-results"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Step 1: Create directory structure
log_info "Step 1: Creating directory structure..."
sudo mkdir -p ${PIPELINE_DIR}/{orchestrator,log-generator,dashboard,apks}
sudo chown -R ubuntu:ubuntu ${PIPELINE_DIR}

# Step 2: Copy files (assuming they're in current directory)
log_info "Step 2: Copying pipeline files..."
if [ -d "./apk-pipeline" ]; then
    cp -r ./apk-pipeline/* ${PIPELINE_DIR}/
else
    log_warn "Source files not found in ./apk-pipeline, assuming already copied"
fi

# Step 3: Create DynamoDB table
log_info "Step 3: Creating DynamoDB table..."
aws dynamodb describe-table --table-name ${DYNAMODB_TABLE} --region ${AWS_REGION} 2>/dev/null || \
aws dynamodb create-table \
    --table-name ${DYNAMODB_TABLE} \
    --attribute-definitions AttributeName=scanId,AttributeType=S \
    --key-schema AttributeName=scanId,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST \
    --region ${AWS_REGION} && \
    log_info "DynamoDB table created: ${DYNAMODB_TABLE}"

# Step 4: Check AWS credentials
log_info "Step 4: Verifying AWS credentials..."
if aws sts get-caller-identity &>/dev/null; then
    log_info "AWS credentials configured correctly"
else
    log_error "AWS credentials not configured. Please run 'aws configure' or attach IAM role."
    exit 1
fi

# Step 5: Build and start Docker containers
log_info "Step 5: Building and starting Docker containers..."
cd ${PIPELINE_DIR}

# Check if docker-compose or docker compose is available
if command -v docker-compose &> /dev/null; then
    DOCKER_COMPOSE="docker-compose"
elif docker compose version &> /dev/null 2>&1; then
    DOCKER_COMPOSE="docker compose"
else
    log_error "Docker Compose not found. Please install Docker Compose."
    exit 1
fi

# Stop any existing containers
${DOCKER_COMPOSE} down 2>/dev/null || true

# Build and start
${DOCKER_COMPOSE} build --no-cache
${DOCKER_COMPOSE} up -d

# Step 6: Wait for services to be healthy
log_info "Step 6: Waiting for services to start..."
sleep 30

# Check container status
log_info "Container status:"
${DOCKER_COMPOSE} ps

# Step 7: Verify Kafka is running
log_info "Step 7: Verifying Kafka..."
${DOCKER_COMPOSE} exec -T kafka kafka-topics.sh --bootstrap-server localhost:9092 --list 2>/dev/null && \
    log_info "Kafka is running" || \
    log_warn "Kafka may still be starting..."

# Step 8: Update nginx configuration (optional)
log_info "Step 8: Nginx configuration..."
if [ -f "/etc/nginx/nginx.conf" ]; then
    log_info "Nginx config snippet saved to ${PIPELINE_DIR}/nginx-pipeline.conf"
    log_warn "Please manually add the nginx configuration:"
    echo "    sudo nano /etc/nginx/sites-available/default"
    echo "    # Add contents from ${PIPELINE_DIR}/nginx-pipeline.conf"
    echo "    sudo nginx -t && sudo systemctl reload nginx"
else
    log_warn "Nginx not detected, skipping configuration"
fi

# Step 9: Final status
echo ""
echo "=========================================="
echo "Deployment Complete!"
echo "=========================================="
echo ""
log_info "Services:"
echo "  - Kafka: localhost:9092"
echo "  - Dashboard API: localhost:3001"
echo "  - Dashboard UI: http://13.205.161.160:3001/"
echo ""
log_info "Commands:"
echo "  - View logs: cd ${PIPELINE_DIR} && ${DOCKER_COMPOSE} logs -f"
echo "  - Restart: cd ${PIPELINE_DIR} && ${DOCKER_COMPOSE} restart"
echo "  - Stop: cd ${PIPELINE_DIR} && ${DOCKER_COMPOSE} down"
echo ""
log_info "To generate test events, use the dashboard UI or:"
echo "  curl -X POST http://localhost:3001/api/events/generate"
echo ""
