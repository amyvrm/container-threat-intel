# Testing Guide

## Running Tests

### Test Structured Outputs

Validates that OpenAI structured outputs are working correctly:

```bash
python tests/test_structured_outputs.py
```

**Expected Output**:
```
✅ SUCCESS! Received valid JSON matching schema
✅ Confidence: 0.90
✅ All validations passed
```

### Test IOC Extraction

Validates IOC extraction from sample articles:

```bash
python tests/test_ioc_extraction.py
```

**Expected Output**:
```
🔍 IOCs Extracted (12):
   • /proc/self/exe
   • docker run --rm -v /:/host alpine /bin/sh
   • nsenter --target 1 --mount --uts --ipc --net --pid -- bash
   • /etc/shadow
   • /var/run/docker.sock
   ... and more

🛡️ CVEs: CVE-2024-21626
📊 Confidence: 0.90
```

### Test Integration

Run full integration tests:

```bash
python tests/test_integration.py
```

## Database Verification

### Check Data Integrity

```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "
SELECT COUNT(*) as total,
       COUNT(source_url) as with_url,
       COUNT(iocs) as with_iocs
FROM behaviors;
"
```

### Verify URL Coverage

Should show 100% coverage:

```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "
SELECT
    ROUND(100.0 * COUNT(source_url) / COUNT(*), 2) as url_coverage_percent
FROM behaviors;
"
```

## API Testing

### Test Health Endpoint

```bash
curl http://localhost:8000/api/v1/health
```

### Test Behaviors Endpoint

```bash
curl http://localhost:8000/api/v1/behaviors?limit=5
```

## Frontend Testing

1. Open browser to `http://localhost:5173`
2. Verify dashboard loads
3. Check that behaviors are displayed
4. Click on a behavior to test modal functionality
5. Verify IOCs, CVEs, and source URLs are shown

## Expected Test Results

- ✅ All structured output tests pass
- ✅ IOC extraction finds ~12 indicators per article
- ✅ Database shows 100% URL coverage
- ✅ API returns valid JSON responses
- ✅ Frontend displays behaviors correctly
