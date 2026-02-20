#!/bin/bash

# Container Threat Intelligence Platform - Setup Script
# This script sets up the complete infrastructure

set -e  # Exit on error

echo "=================================================="
echo "Container Threat Intelligence Platform - Setup"
echo "=================================================="
echo ""

# Check if .env file exists
if [ ! -f .env ]; then
    echo "❌ Error: .env file not found"
    echo "Please create .env file from .env.example"
    exit 1
fi

echo "✅ Found .env file"
echo ""

# Step 1: Start infrastructure
echo "📦 Step 1: Starting PostgreSQL and Redis..."
docker-compose up -d postgres redis

echo "⏳ Waiting for PostgreSQL to be ready..."
for i in {1..30}; do
    if docker exec threat-intel-postgres pg_isready -U postgres > /dev/null 2>&1; then
        echo "✅ PostgreSQL is ready"
        break
    fi
    echo -n "."
    sleep 1
done
echo ""

echo "⏳ Waiting for Redis to be ready..."
for i in {1..10}; do
    if docker exec threat-intel-redis redis-cli ping > /dev/null 2>&1; then
        echo "✅ Redis is ready"
        break
    fi
    echo -n "."
    sleep 1
done
echo ""

# Step 2: Run migrations
echo "🗄️  Step 2: Running database migrations..."

# Check if database exists, create if not
docker exec threat-intel-postgres psql -U postgres -c "SELECT 1 FROM pg_database WHERE datname = 'threat_intel'" | grep -q 1 || \
    docker exec threat-intel-postgres psql -U postgres -c "CREATE DATABASE threat_intel"

echo "   - Running schema.sql..."
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f /migrations/schema.sql

echo "   - Running add_url_tracking.sql..."
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f /migrations/add_url_tracking.sql

echo "   - Running add_ioc_storage.sql..."
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f /migrations/add_ioc_storage.sql

echo "✅ Database migrations complete"
echo ""

# Step 3: Verify setup
echo "🔍 Step 3: Verifying setup..."

# Check containers are running
if docker ps | grep -q threat-intel-postgres && docker ps | grep -q threat-intel-redis; then
    echo "✅ All containers running"
else
    echo "❌ Some containers are not running"
    exit 1
fi

# Check database
BEHAVIOR_COUNT=$(docker exec threat-intel-postgres psql -U postgres -d threat_intel -tAc "SELECT COUNT(*) FROM behaviors;")
echo "   - Behaviors in database: $BEHAVIOR_COUNT"

echo ""
echo "=================================================="
echo "✅ Setup Complete!"
echo "=================================================="
echo ""
echo "Next Steps:"
echo "  1. Install Python dependencies: pip install -r requirements.txt"
echo "  2. Start API server: python api_server.py"
echo "  3. Start frontend: cd ../frontend && npm install && npm run dev"
echo "  4. Run collection: python agent_pipeline.py"
echo ""
echo "URLs:"
echo "  - API: http://localhost:8000"
echo "  - Frontend: http://localhost:5173"
echo "  - PostgreSQL: localhost:5432"
echo "  - Redis: localhost:6379"
echo ""
