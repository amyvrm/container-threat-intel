# API Reference

## Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Health check |
| `GET` | `/api/v1/stats` | System statistics |
| `GET` | `/api/v1/behaviors` | List behaviors |
| `GET` | `/api/v1/behaviors/{id}` | Get single behavior |
| `GET` | `/docs` | OpenAPI documentation |

## Usage Examples

### Get Behaviors

```bash
curl http://localhost:8000/api/v1/behaviors?limit=10
```

### Get System Stats

```bash
curl http://localhost:8000/api/v1/stats
```

### Health Check

```bash
curl http://localhost:8000/api/v1/health
```

## OpenAPI Documentation

Interactive API documentation is available at:

```
http://localhost:8000/docs
```

This provides:
- Complete endpoint reference
- Request/response schemas
- Try-it-out functionality
- Authentication details
