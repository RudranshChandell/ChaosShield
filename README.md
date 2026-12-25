# ChaosShield Engine

AI-powered threat detection and automated remediation service built with **Spring Boot 4.1**, **Java 21**, **Redis Stack Vector Search**, **Apache Kafka**, and **Ollama**.

## What's in This Repository

```text
ChaosShield/
├── .github/workflows/
│   └── ci.yml                 # Maven build/test, Compose validation, Docker image build
├── chaoshield-engine/         # Spring Boot 4.1 / Java 21 service
│   ├── Dockerfile             # Multi-stage non-root container image
│   ├── .dockerignore
│   ├── pom.xml
│   └── src/
└── chaosshield-infra/
    ├── .env.example           # Environment variable template
    └── docker-compose.yml     # Kafka, Redis Stack, Engine (+ optional Kafka UI & Ollama)
```

> Note: Companion repositories referenced in earlier drafts (`Target-vulnerable-app` and GitHub Auto-PR integration) are not included in this repository.

## Architecture

1. `ThreatDefenseFilter` inspects incoming query payloads (skipping `/api/threats/**`, `/actuator/**`, and `/error`).
2. `OllamaEmbeddingService` embeds text using `nomic-embed-text` (768 dimensions).
3. `ThreatSearchService` queries the Redis Stack HNSW index (`threat_index`) using cosine similarity (`FT.SEARCH ... KNN`).
4. `AutomatedDefenseService` classifies the score:
   - `<= DEFENSE_BLOCK_THRESHOLD` (default `0.38`): `BLOCK_IMMEDIATELY` (HTTP `403` JSON response + optional remediation patch via `AutoRemediationService` / Ollama `llama3`).
   - `<= DEFENSE_AUDIT_THRESHOLD` (default `0.50`): `FLAG_FOR_AUDIT`.
   - `> DEFENSE_AUDIT_THRESHOLD`: `ALLOW_TRAFFIC`.
5. Kafka consumers listen on `k8s-security-events` (indexes incoming alerts into Redis) and `security-logs` (evaluates incoming logs).

## Prerequisites

- **Docker** with Docker Compose v2 (recommended for deployment)
- **Ollama** running either on the host (`nomic-embed-text` and `llama3` pulled) or via the `local-ai` Compose profile
- For local builds without Docker: **JDK 21** and **Maven 3.9+** (or `./mvnw`)

## Quick Start (Docker Compose)

1. Create your environment file from the template and set a strong `REDIS_PASSWORD`:

```bash
cp chaosshield-infra/.env.example chaosshield-infra/.env
```

2. Pull the required Ollama models (if running Ollama on the host):

```bash
ollama pull nomic-embed-text
ollama pull llama3
```

3. Start the core stack (`kafka`, `redis`, `engine`):

```bash
docker compose -f chaosshield-infra/docker-compose.yml up -d --build
```

Optional profiles:

```bash
# Include Kafka UI (bound to 127.0.0.1:8085)
docker compose -f chaosshield-infra/docker-compose.yml --profile tools up -d

# Run Ollama inside Docker (set OLLAMA_BASE_URL=http://ollama:11434 in .env)
docker compose -f chaosshield-infra/docker-compose.yml --profile local-ai up -d
docker exec chaosshield-ollama ollama pull nomic-embed-text
docker exec chaosshield-ollama ollama pull llama3
```

### Services & Ports

| Service | Port | Binding | Notes |
|---------|------|---------|-------|
| ChaosShield Engine | `8080` (`SERVER_PORT`) | `0.0.0.0` | API + Actuator probes |
| Kafka | `9092` | `127.0.0.1` | Internal listener: `kafka:29092` |
| Redis Stack | `6379` | `127.0.0.1` | Requires `REDIS_PASSWORD`, AOF enabled |
| Redis Insight | `8001` | `127.0.0.1` | Visual Redis UI |
| Kafka UI (`tools` profile) | `8085` (`KAFKA_UI_PORT`) | `127.0.0.1` | Optional cluster UI |
| Ollama (`local-ai` profile) | `11434` | `127.0.0.1` | Optional containerized LLM |

## Local Development (Without Containerizing Engine)

```bash
cd chaoshield-engine
./mvnw spring-boot:run
```

Ensure `KAFKA_BOOTSTRAP_SERVERS`, `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, and `OLLAMA_BASE_URL` are set in your environment. Set `CHAOS_SEED_ENABLED=true` only in dev environments to seed 3 sample threat vectors on startup, and `CHAOS_SIMULATOR_ENABLED=true` to emit periodic mock alerts.

## Configuration Reference

| Variable | Default | Purpose |
|----------|---------|---------|
| `SERVER_PORT` | `8080` | HTTP server port |
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Kafka broker address (producer & consumer) |
| `KAFKA_CONSUMER_GROUP_ID` | `chaosshield-engine-group` | Default consumer group |
| `REDIS_HOST` | `localhost` | Redis Stack hostname |
| `REDIS_PORT` | `6379` | Redis Stack port |
| `REDIS_PASSWORD` | *(empty locally; required in Compose)* | Redis password |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama API base URL |
| `OLLAMA_EMBEDDING_MODEL` | `nomic-embed-text` | Embedding model name |
| `OLLAMA_REMEDIATION_MODEL` | `llama3` | Remediation model name |
| `OLLAMA_CONNECT_TIMEOUT_SECONDS` | `5` | Ollama HTTP connect timeout |
| `OLLAMA_REQUEST_TIMEOUT_SECONDS` | `30` | Ollama HTTP request timeout |
| `DEFENSE_BLOCK_THRESHOLD` | `0.38` | Cosine distance block threshold |
| `DEFENSE_AUDIT_THRESHOLD` | `0.50` | Cosine distance audit threshold |
| `REMEDIATION_ENABLED` | `true` | Toggle LLM patch generation on block |
| `REDIS_RECREATE_INDEX` | `false` | Drop/recreate `threat_index` on startup (keep `false` in prod) |
| `CHAOS_SEED_ENABLED` | `false` | Seed 3 sample vectors on startup (dev only) |
| `CHAOS_SIMULATOR_ENABLED` | `false` | Emit mock Kafka alerts every 5s (dev only) |
| `LOG_LEVEL` | `INFO` | Log level for `com.chaosshield` |

## API & Health Endpoints

- `GET /api/threats/search?type=<description>` — returns top 3 nearest threat vectors from Redis.
- `GET /api/threats/evaluate?prompt=<text>` — evaluates similarity score, defense action, and optional remediation snippet.
- `GET /actuator/health` — overall health status.
- `GET /actuator/health/liveness` — Kubernetes liveness probe (`livenessState`).
- `GET /actuator/health/readiness` — Kubernetes readiness probe (`readinessState`).
- `GET /actuator/info` — application info.

## Building & Testing

```bash
cd chaoshield-engine
./mvnw verify
```

To build the Docker image directly:

```bash
docker build -t chaosshield-engine:latest ./chaoshield-engine
```

## License

MIT License.
