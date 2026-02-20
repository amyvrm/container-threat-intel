# Container Threat Intelligence Platform

> AI-Powered Behavioral Analysis for Container & Kubernetes Security

An automated threat intelligence platform that uses GPT-4o-mini to extract attacker behaviors, IOCs, and CVEs from security blogs and GitHub POCs. Focused on container/Kubernetes attack techniques with MITRE ATT&CK mapping.

![Platform](https://img.shields.io/badge/Platform-Container%20%7C%20Kubernetes-blue)
![AI](https://img.shields.io/badge/AI-GPT--4o--mini-green)
![Database](https://img.shields.io/badge/Database-PostgreSQL-blue)
![Frontend](https://img.shields.io/badge/Frontend-React%2BTypeScript-61DAFB)
![Backend](https://img.shields.io/badge/Backend-FastAPI-009688)

---

## 🎯 What It Does

**Automated Threat Intelligence Collection**:
- Monitors 6+ security blogs (Unit42, Sysdig, Aquasec, CrowdStrike, etc.)
- Uses AI to extract attacker behaviors from articles
- Automatically extracts IOCs (file paths, commands, IPs, domains)
- Maps behaviors to MITRE ATT&CK framework
- Provides interactive web dashboard with detailed behavior views

**Key Features**:
- **100% URL Coverage**: Every behavior has direct link to source (GitHub POC or blog article)
- **Structured Outputs**: OpenAI structured outputs feature guarantees confidence scores (0.0-1.0)
- **IOC Extraction**: Automatically extracts ~12 indicators per article
- **MITRE Mapping**: Behaviors mapped to techniques (T1611, T1068, etc.)
- **Interactive Dashboard**: React frontend with click-to-expand behavior details
- **REST API**: FastAPI backend with OpenAPI documentation

---

## 🚀 Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+
- Docker & Docker Compose
- OpenAI API key (or Trend Micro AI endpoint)

### 1. Set Up Environment

```bash
# Create .env file
cat > .env <<EOF
# OpenAI Configuration (required)
OPENAI_API_KEY=your_api_key_here
OPENAI_BASE_URL=https://api.openai.com/v1

# Database Configuration
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_USER=postgres
POSTGRES_PASSWORD=your_password
POSTGRES_DB=threat_intel

# Redis Configuration
REDIS_URL=redis://localhost:6379/0
EOF
```

### 2. Start Infrastructure

**Option A: Automated Setup (Recommended)**
```bash
# Run the setup script
./setup.sh
```

**Option B: Manual Setup**
```bash
# Start PostgreSQL + Redis with docker-compose
docker-compose up -d postgres redis

# Wait for PostgreSQL to be ready (may take 10-30 seconds)
until docker exec threat-intel-postgres pg_isready -U postgres > /dev/null 2>&1; do
  echo "Waiting for PostgreSQL..."
  sleep 1
done
echo "✅ PostgreSQL is ready"

# Run database migrations (in order)
# Note: migrations/ folder is mounted as volume in docker-compose
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f /migrations/schema.sql
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f /migrations/add_url_tracking.sql
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f /migrations/add_ioc_storage.sql
```

**Alternative: Run migrations from host**
```bash
# If docker-compose volume mount doesn't work, run from host:
docker exec -i threat-intel-postgres psql -U postgres -d threat_intel < migrations/schema.sql
docker exec -i threat-intel-postgres psql -U postgres -d threat_intel < migrations/add_url_tracking.sql
docker exec -i threat-intel-postgres psql -U postgres -d threat_intel < migrations/add_ioc_storage.sql
```

**Verify Setup**
```bash
# Check containers are running
docker ps | grep threat-intel

# Check database has tables
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "\dt"

# Check behavior count
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "SELECT COUNT(*) FROM behaviors;"
```

### 3. Install Dependencies

```bash
# Backend
pip install -r requirements.txt

# Frontend
cd ../frontend
npm install
```

### 4. Run the Platform

**Terminal 1: Start Backend API**
```bash
cd agentic-threat-intel
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
# API: http://localhost:8000
# Docs: http://localhost:8000/docs
# Health: http://localhost:8000/api/v1/health
```

**Terminal 2: Start Frontend**
```bash
cd frontend
npm run dev
# Dashboard: http://localhost:5173
```

**Terminal 3: Run Article Collection**
```bash
cd agentic-threat-intel
python agent_pipeline.py
# Collects from security blogs (Unit42, Sysdig, Aquasec, etc.)
```

**Terminal 4: Run GitHub POC Collection (Optional)**
```bash
cd agentic-threat-intel
python github_poc_collector.py
# Collects proof-of-concept exploits from GitHub
```

---

## 📚 Documentation

Detailed documentation is available in the [docs/](docs/) folder:

- **[Architecture](docs/ARCHITECTURE.md)** - System architecture and technology stack
- **[Database Schema](docs/DATABASE.md)** - Database tables, fields, and queries
- **[API Reference](docs/API.md)** - REST API endpoints and usage
- **[Configuration](docs/CONFIGURATION.md)** - Environment variables and RSS feeds
- **[Usage Guide](docs/USAGE.md)** - How to use the platform
- **[Testing](docs/TESTING.md)** - Running tests and verification
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** - Common issues and solutions
- **[Development](docs/DEVELOPMENT.md)** - How it works, IOC extraction, project structure
- **[Demo Guide](docs/DEMO_GUIDE.md)** - Demo walkthrough

---

## 📈 Current Status

| Metric | Value |
|--------|-------|
| **Behaviors Collected** | 21+ |
| **URL Coverage** | 100% |
| **Confidence Range** | 0.0 - 0.95 |
| **Average IOCs/Article** | ~12 |
| **MITRE Techniques** | 15+ |
| **Zero Parse Errors** | ✅ |

---

## 📚 References

- **OpenAI Structured Outputs**: https://platform.openai.com/docs/guides/structured-outputs
- **MITRE ATT&CK**: https://attack.mitre.org/
- **Falco Rules**: https://falco.org/docs/rules/

---

## 📝 License

MIT License

---

## 🤝 Contributing

Contributions welcome! Fork, create feature branch, commit, push, open PR.

---

**Made with Claude Code** 🤖
