# 🛡️ ChaosShield & Target-vulnerable-app 
## AI-Powered Self-Healing Security Shield & Testbed

**Java 21/22** | **Spring Boot 4.x** | **Redis Stack (Vector Search)** | **Apache Kafka** | **Ollama LLMs** | **GitHub API**

ChaosShield (and its companion `Target-vulnerable-app`) represents an advanced, closed-loop AI-driven DevSecOps security ecosystem. It acts as an autonomous threat monitoring, request-filtering, and self-healing system. By combining real-time streaming (Kafka), high-dimensional vector search (Redis RediSearch with HNSW index), local Large Language Models (Ollama), and GitHub orchestration, the ecosystem is capable of not only detecting and blocking threats in-flight but also dynamically writing code fixes, patching running local disks, and automatically submitting security pull requests to fix underlying application vulnerabilities.

---

## 🚀 Core Features

### 🛡️ ChaosShield Security Engine Capabilities
* **Vector-Based Threat Indexing:** Initializes an HNSW vector index (`threat_index`) in Redis on boot via `RedisConfig`. It automatically processes attack descriptions into 768-dimensional embeddings using a local Ollama instance running the `nomic-embed-text` model.
* **Inline Request Interception & Blocking:** Utilizes `ThreatDefenseFilter` to inspect query parameters in real time. Incoming inputs are vectorized and matched against stored threat vectors using K-Nearest Neighbors (KNN) search. Requests with a similarity score below a critical threshold (e.g., 0.38 cosine distance) are instantly blocked (`HTTP 403 Forbidden`).
* **Real-time Streaming Analytics:** Consumes runtime traffic logs and container security notifications from Apache Kafka topics (`traffic-logs`, `runtime-errors`, `k8s-security-events`, `security-logs`) using custom consumers (`KafkaConsumerService`, `SecurityEventConsumer`, and `ThreatKafkaConsumer`).
* **Automated LLM Patch Generation:** When critical threats or runtime failures are detected, it invokes a local Ollama instance (using the `llama3` model) via `AutoRemediationService` to construct syntactically correct Spring Security filter rule changes or Java controller sanitization patches.
* **Autonomous GitHub Pull Request Remediation:** Integrates with the GitHub REST API through `GitHubService` to automatically create a unique fix branch, commit the AI-generated code patch, and open a Pull Request against the target application's main branch.
* **Process Watchdog & Live Local Repair:** Spawns and monitors the Target App build process dynamically via `SystemRunnerService`. If a compilation crash is detected, it parses the standard output error logs to isolate the broken file, prompts Ollama to fix the compilation error, overwrites the code on the local disk instantly for immediate recovery, and raises a corresponding GitHub PR in parallel.
* **Attack Simulation Engine:** Incorporates a scheduled `ThreatSimulator` that automatically broadcasts mock Kubernetes/container data exfiltration alerts to Kafka every 5 seconds, providing a continuous traffic simulation for security audits.

### 🎯 Target Vulnerable Application Capabilities
* **Vulnerable Mock Endpoint:** Exposes a user search endpoint (`GET /api/v1/users/search`) in `VulnerableUserController` designed with basic regex keyword sanitation to serve as a target for injection testing.
* **Real-time Traffic Telemetry:** Forwards every incoming search query payload to the `traffic-logs` Kafka topic using `KafkaProducerService` for asynchronous inspection by ChaosShield.
* **Automated Runtime Crash Telemetry:** Includes a `GlobalExceptionHandler` that intercepts all unhandled controller exceptions, serializes stack trace details, and broadcasts them to the `runtime-errors` Kafka topic, triggering the self-healing remediation workflow.

---

## 🛠️ Technical Stack

### Backend & Core Engines
* **Core Systems:** Java 22 (ChaosShield Engine), Java 21 (Target Vulnerable App)
* **Framework:** Spring Boot 4.1.0 (with Maven build tool)
* **JSON Processing:** Jackson Databind (for parsing HTTP and Kafka payloads)

### AI & Vector Search Database
* **Vector Search & Caching:** Redis Stack (runs RediSearch module for HNSW index, Cosine distance metric)
* **Local AI Models:** Ollama service
  * `nomic-embed-text` (for generating 768-dimension coordinate embeddings)
  * `llama3` (for code patching, self-healing, and compilation recovery text generation)

### Real-Time Streaming & Messaging
* **Broker:** Apache Kafka (runs inside Docker infrastructure)
* **Java Driver:** Spring-Kafka (utilizing JSON serialization templates and multi-topic consumers)

### Orchestration & Infrastructure
* **Docker Containerization:** Docker Compose spawning Kafka, Kafka-UI, and Redis Stack
* **Continuous Remediation Client:** Spring REST Template integrated with GitHub API
* **Watchdog Process Runner:** OS-level ProcessBuilder capturing Maven console streams

---

## 📂 Project Architecture

The workspace is organized into two primary project folders representing the security coordinator (`ChaosShield`) and the monitored target service (`Target-vulnerable-app`):

### Directory Structure
```text
ChaosShield/
├── chaosshield-infra/                # Local dev containers orchestration
│   └── docker-compose.yml              # Orchestrates Kafka, Kafka-UI, and Redis Stack
└── chaoshield-engine/                # Spring Boot Security Coordinator (Port 8080)
    ├── pom.xml                       # Java 22 & Spring Boot 4.1.0 dependencies
    └── src/main/java/
        └── com/chaosshield/engine/
            ├── EngineApplication.java   # App entrypoint; spawns watchdog monitoring thread
            ├── config/
            │   ├── DataSeeder.java      # Pre-seeds known SQLi/exfiltration signatures into Redis
            │   └── RedisConfig.java     # Configures HNSW Vector index on startup
            ├── consumer/
            │   ├── SecurityEventConsumer.java # Vectorizes and saves k8s events to Redis
            │   └── ThreatKafkaConsumer.java   # Evaluates general security logs via KNN
            ├── controller/
            │   ├── GitHubTestController.java  # Rest endpoint to manually trigger GitHub PRs
            │   └── ThreatController.java      # REST APIs for threat evaluation & vector KNN searches
            ├── entity/
            │   └── SecurityEventDocument.java # Redis hash schema definition for events
            ├── filter/
            │   └── ThreatDefenseFilter.java   # In-line HTTP filter performing request drops
            ├── model/
            │   ├── ContainerSecurityEvent.java # DTO for mock container metrics
            │   └── ThreatEvaluationResult.java # DTO for blocking & patching decisions
            ├── producer/
            │   └── ThreatSimulator.java       # Emits simulated attacks to Kafka
            ├── repository/
            │   └── SecurityEventRepository.java # CRUD operations mapping Spring Data Redis
            └── service/
                ├── AutomatedDefenseService.java # Threshold manager (decides BLOCK/AUDIT/ALLOW)
                ├── AutoRemediationService.java # Queries Ollama to write patch instructions
                ├── GitHubService.java          # Branches, commits, and opens PRs on GitHub
                ├── KafkaConsumerService.java   # Self-healing handler for runtime-errors and traffic logs
                ├── OllamaEmbeddingService.java # Generates 768D embeddings & handles mock patches
                ├── SystemRunnerService.java    # Spawns Target App, parses compile errors, patches local disks
                └── ThreatVectorService.java    # Saves float arrays into Redis hashes
Target-vulnerable-app/                # Monitored Target Application (Port 8081)
├── pom.xml                       # Java 21 & Spring Boot 4.1.0 dependencies
└── src/main/
    └── java/com/targetapp/Target_vulnerable_app/
        ├── TargetVulnerableAppApplication.java # Target App entrypoint
        ├── GlobalExceptionHandler.java          # Catches exceptions, publishes stack traces to Kafka
        ├── config/
        │   └── KafkaProducerConfig.java        # Spring Kafka setup properties
        ├── controller/
        │   └── VulnerableUserController.java   # HTTP search controller publishing to traffic-logs
        └── service/
            └── KafkaProducerService.java       # Sends search strings to Kafka topic
    └── resources/
        └── application.properties              # Defines Port (8081) and local Kafka addresses
⚙️ Setup & Installation
Prerequisites
Java Development Kit (JDK): JDK 21 (for Target App) and JDK 22 (for ChaosShield Engine)

Docker & Docker Compose: Installed and running locally

Ollama: Running locally on port 11434 with the models pre-loaded:

Bash
ollama pull nomic-embed-text
ollama pull llama3
1. Infrastructure Bootup
Navigate to the infrastructure directory inside ChaosShield and start Redis Stack and Kafka containers:

PowerShell
cd d:\Github\ChaosShield\chaosshield-infra
docker-compose up -d
This spawns:

Kafka Broker: localhost:9092

Kafka-UI: http://localhost:8085 (for verifying message topics)

Redis Stack: localhost:6379 (with password: chaosshieldpass)

Redis Insight Dashboard: http://localhost:8001 (to visualize vector hashes)

2. Configure Environment Properties
Open application.properties inside the ChaosShield engine directory and configure your GitHub developer options:

Properties
github.token=your_github_personal_access_token
github.owner=your_github_username
github.repo=Target-vulnerable-app
(Ensure that the token has permissions to write files and create branches/Pull Requests in your fork of Target-vulnerable-app)

3. Running ChaosShield Engine
Navigate to the engine directory and start the Spring Boot project using Maven:

PowerShell
cd d:\Github\ChaosShield\chaoshield-engine
mvn spring-boot:run
On startup, ChaosShield will:

Initialize the 768D vector schema in Redis.

Generate embeddings and seed initial test threat vectors.

Automatically execute SystemRunnerService, which invokes mvn spring-boot:run to compile and launch Target-vulnerable-app on port 8081 in a background thread.

Begin monitoring console compilation logs and streaming channels.

🗺️ API Endpoints Reference
🛡️ ChaosShield Engine APIs (chaosshield-engine - Port 8080)
🔍 Threat Diagnostics & Evaluation (/api/threats)
GET /api/threats/search?type={vector_description}

Description: Computes the embedding of the input search query string and retrieves the top 3 closest threat patterns stored in Redis.

GET /api/threats/evaluate?prompt={input_query}

Description: Performs a 1-KNN search, calculates the similarity score, and triggers self-healing patches if the distance is below the threshold. Returns the complete JSON action layout.

🐙 Integration Testing (/api/test/github)
GET /api/test/github/pr

Description: Mock trigger that forces GitHubService to create a new branch on GitHub, commit a sanitized version of VulnerableUserController.java, and submit a security Pull Request.

🎯 Target Application APIs (target-vulnerable-app - Port 8081)
👥 Application Features (/api/v1/users)
GET /api/v1/users/search?query={search_string}

Description: Sanitizes the input string and logs the search query payload to the traffic-logs Kafka topic.

🤝 Contribution Guidelines
We welcome contributions to strengthen this automated DevSecOps self-healing sandbox!

Fork the repositories (ChaosShield and Target-vulnerable-app).

Create your feature branch (git checkout -b feature/AmazingSecurityControl).

Commit your additions (git commit -m 'Add LLM prompt guardrails to auto-patching').

Push to the branch (git push origin feature/AmazingSecurityControl).

Open a Pull Request.
