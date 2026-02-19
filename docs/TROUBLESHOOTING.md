# Troubleshooting

## Database Connection Error

**Symptom**: Cannot connect to PostgreSQL database

**Solution**:

```bash
# Check if PostgreSQL is running
docker ps | grep postgres

# Start PostgreSQL
docker-compose up -d postgres

# Check logs
docker logs threat-intel-postgres
```

## Frontend Not Loading

**Symptom**: Dashboard shows blank page or error

**Solution**:

```bash
# Check if API is running
curl http://localhost:8000/api/v1/health

# Restart frontend
cd frontend && npm run dev

# Check for port conflicts
lsof -i :5173
```

## API Not Responding

**Symptom**: API requests timeout or return errors

**Solution**:

```bash
# Check if backend is running
ps aux | grep api_server

# Start backend
python api_server.py

# Check logs for errors
tail -f logs/api.log
```

## LLM API Errors

**Symptom**: "Invalid API key" or "Rate limit exceeded"

**Solution**:

1. Verify `.env` file has correct `OPENAI_API_KEY`
2. Check `OPENAI_BASE_URL` is set correctly
3. Verify API key has sufficient credits
4. Check rate limits on OpenAI dashboard

## Database Migration Errors

**Symptom**: Migration scripts fail to run

**Solution**:

```bash
# Check if migrations table exists
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "\dt"

# Re-run migrations
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f migrations/add_url_tracking.sql
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f migrations/add_ioc_storage.sql
```

## No Data Collected

**Symptom**: Database is empty after running collection

**Solution**:

1. Check RSS feeds are accessible
2. Verify OpenAI API key is working
3. Check logs for errors:
   ```bash
   python agent_pipeline.py 2>&1 | tee collection.log
   ```
4. Ensure articles are container/k8s related (relevance filter)

## Docker Compose Issues

**Symptom**: Services fail to start

**Solution**:

```bash
# Stop all containers
docker-compose down

# Remove volumes (WARNING: deletes data)
docker-compose down -v

# Rebuild and start
docker-compose up -d --build

# Check logs
docker-compose logs -f
```

## Port Already in Use

**Symptom**: "Address already in use" error

**Solution**:

```bash
# Find process using port 8000 (API)
lsof -i :8000
kill -9 <PID>

# Find process using port 5173 (Frontend)
lsof -i :5173
kill -9 <PID>

# Find process using port 5432 (PostgreSQL)
lsof -i :5432
kill -9 <PID>
```

## Getting Help

If issues persist:

1. Check GitHub issues: [project issues page]
2. Review logs in `logs/` directory
3. Enable debug mode in `config.yaml`
4. Contact the development team
