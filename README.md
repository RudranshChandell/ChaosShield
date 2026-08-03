# 🛡️ ChaosShield
### AI-Powered Self-Healing DevSecOps Security Platform

> Autonomous Threat Detection • Vector Search • AI Remediation • GitHub Auto PR • Runtime Self-Healing

---

## 📖 Overview

**ChaosShield** is an AI-powered autonomous security platform designed to detect, analyze, block, and remediate security threats in real time.

The project works together with its companion application **Target-vulnerable-app**, creating a closed-loop DevSecOps ecosystem capable of:

- Detecting malicious requests
- Blocking attacks using vector similarity search
- Monitoring runtime failures
- Generating AI-powered security patches
- Repairing local source code automatically
- Creating GitHub Pull Requests with generated fixes

The platform combines **Spring Boot**, **Redis Stack Vector Search**, **Apache Kafka**, **Ollama LLMs**, and the **GitHub REST API** into a fully automated security workflow.

---

# 🚀 Architecture

```
                     Incoming HTTP Requests
                               │
                               ▼
                  ThreatDefenseFilter
                               │
            ┌──────────────────┴──────────────────┐
            │                                     │
      Safe Request                         Suspicious Request
            │                                     │
            ▼                                     ▼
     Target Application                 Redis Vector Search
                                                │
                                    Similar Threat Found?
                                         │
                           ┌─────────────┴─────────────┐
                           │                           │
                         NO                           YES
                           │                           │
                           ▼                           ▼
                    Allow Request              Block Request (403)
                                                    │
                                                    ▼
                                           Kafka Security Event
                                                    │
                                                    ▼
                                          Auto Remediation
                                                    │
                                                    ▼
                                         Ollama (Llama3)
                                                    │
                                                    ▼
                                       Generate Java Patch
                                                    │
                                                    ▼
                                         GitHub Pull Request
```

---

# ✨ Core Features

## 🛡️ Threat Detection

- Vector similarity based attack detection
- 768-dimensional embeddings
- Redis HNSW vector indexing
- Real-time KNN search
- HTTP request interception
- Automatic malicious request blocking

---

## 🤖 AI Self-Healing

- Runtime crash monitoring
- AI-generated Java patches
- Spring Security filter generation
- Controller sanitization
- Automatic compilation recovery
- Local disk patching

---

## 📡 Event Streaming

Consumes multiple Kafka topics:

- traffic-logs
- runtime-errors
- security-logs
- k8s-security-events

Provides real-time security analytics and autonomous remediation.

---

## 🐙 GitHub Automation

Automatically:

- Creates security branches
- Commits generated fixes
- Opens Pull Requests
- Preserves original code history

---

## 🔄 Process Watchdog

ChaosShield continuously monitors the target application.

If compilation fails:

1. Reads Maven console output
2. Identifies broken source file
3. Sends error to Ollama
4. Generates corrected Java code
5. Rewrites local source
6. Restarts application
7. Creates GitHub PR

---

# 🎯 Target Vulnerable Application

The companion application intentionally contains vulnerable endpoints for testing.

Features include:

- Mock vulnerable REST API
- Runtime exception telemetry
- Kafka event publishing
- Injection testing endpoint
- Security sandbox

---

# 🛠 Technology Stack

## Backend

- Java 22
- Java 21
- Spring Boot 4.x
- Maven

## AI

- Ollama
- llama3
- nomic-embed-text

## Database

- Redis Stack
- RediSearch
- HNSW Vector Index

## Messaging

- Apache Kafka
- Spring Kafka

## DevOps

- Docker
- Docker Compose
- GitHub REST API

---

# 📂 Project Structure

```
ChaosShield
│
├── chaosshield-infra
│   └── docker-compose.yml
│
├── chaosshield-engine
│   ├── config
│   ├── consumer
│   ├── controller
│   ├── entity
│   ├── filter
│   ├── model
│   ├── producer
│   ├── repository
│   └── service
│
└── Target-vulnerable-app
    ├── controller
    ├── service
    ├── config
    └── resources
```

---

# ⚙️ Prerequisites

Install the following:

- JDK 21
- JDK 22
- Docker Desktop
- Docker Compose
- Maven
- Ollama

Download required AI models:

```bash
ollama pull nomic-embed-text
ollama pull llama3
```

---

# 🚀 Installation

## 1. Clone Repository

```bash
git clone https://github.com/yourusername/ChaosShield.git
```

---

## 2. Start Infrastructure

```bash
cd chaosshield-infra
docker-compose up -d
```

Services:

| Service | Port |
|---------|------|
| Kafka | 9092 |
| Kafka UI | 8085 |
| Redis Stack | 6379 |
| Redis Insight | 8001 |

---

## 3. Configure GitHub

Update:

```
application.properties
```

```properties
github.token=YOUR_TOKEN
github.owner=YOUR_USERNAME
github.repo=Target-vulnerable-app
```

---

## 4. Run ChaosShield

```bash
cd chaoshield-engine

mvn spring-boot:run
```

ChaosShield automatically:

- Creates vector index
- Seeds attack database
- Starts Target Application
- Launches monitoring threads
- Begins Kafka consumption

---

# 📡 API Reference

## Threat Search

```
GET /api/threats/search?type={description}
```

Returns nearest attack vectors.

---

## Threat Evaluation

```
GET /api/threats/evaluate?prompt={text}
```

Returns

- Similarity score
- Threat classification
- AI remediation decision

---

## GitHub Test

```
GET /api/test/github/pr
```

Creates a mock Pull Request.

---

## Target Application

```
GET /api/v1/users/search?query={text}
```

Publishes search payload to Kafka for inspection.

---

# 🔄 Security Workflow

```text
User Request
      │
      ▼
ThreatDefenseFilter
      │
      ▼
Redis Vector Search
      │
      ▼
Threat Found?
      │
 ┌────┴────┐
 │         │
NO        YES
 │         │
 ▼         ▼
Allow   Block (403)
             │
             ▼
      Kafka Event
             │
             ▼
      Ollama AI Patch
             │
             ▼
    Local Code Repair
             │
             ▼
    GitHub Pull Request
```

---

# 📈 Future Enhancements

- Kubernetes Operator
- Prometheus Metrics
- Grafana Dashboards
- Multi-model AI Support
- RAG Knowledge Base
- CVE Intelligence Integration
- Multi-language Patch Generation
- Cloud Deployment Support

---

# 🤝 Contributing

Contributions are welcome!

```bash
Fork the repository

Create a feature branch

git checkout -b feature/NewFeature

Commit changes

git commit -m "Add new feature"

Push

git push origin feature/NewFeature

Open a Pull Request
```

---

# 📄 License

Distributed under the MIT License.

See the **LICENSE** file for details.

---

# ⭐ If you found this project useful...

Give it a ⭐ on GitHub and help support AI-powered DevSecOps research!
