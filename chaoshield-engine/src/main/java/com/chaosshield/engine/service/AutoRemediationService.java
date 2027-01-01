package com.chaosshield.engine.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@Service
public class AutoRemediationService {

    private static final Logger log = LoggerFactory.getLogger(AutoRemediationService.class);

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final String baseUrl;
    private final String model;
    private final Duration requestTimeout;
    private final boolean enabled;
    private final boolean ollamaEnabled;
    private volatile String activeMode;

    public AutoRemediationService(
            @Value("${chaosshield.ollama.base-url:http://localhost:11434}") String baseUrl,
            @Value("${chaosshield.ollama.remediation-model:llama3}") String model,
            @Value("${chaosshield.ollama.connect-timeout-seconds:3}") long connectTimeoutSeconds,
            @Value("${chaosshield.ollama.request-timeout-seconds:20}") long requestTimeoutSeconds,
            @Value("${chaosshield.remediation.enabled:true}") boolean enabled,
            @Value("${chaosshield.ollama.enabled:true}") boolean ollamaEnabled) {
        this.baseUrl = baseUrl.replaceAll("/+$", "");
        this.model = model;
        this.requestTimeout = Duration.ofSeconds(requestTimeoutSeconds);
        this.enabled = enabled;
        this.ollamaEnabled = ollamaEnabled;
        this.activeMode = !enabled ? "disabled" : (ollamaEnabled ? "ollama-" + model : "rule-template");
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(connectTimeoutSeconds))
                .build();
    }

    public String getActiveMode() {
        return activeMode;
    }

    public String generateFixSnippet(String attackType, String userPayload) {
        if (!enabled) {
            activeMode = "disabled";
            return "// Automated remediation is disabled (chaosshield.remediation.enabled=false)";
        }

        if (!ollamaEnabled) {
            activeMode = "rule-template";
            return buildTemplateSnippet(attackType);
        }

        try {
            String systemPrompt = "You are a senior Application Security AI. "
                    + "A threat was just blocked. Generate a concise Spring Security filter or rule to patch it.\n"
                    + "Attack Type: " + attackType + "\n"
                    + "Payload: " + userPayload;

            Map<String, Object> requestBody = new HashMap<>();
            requestBody.put("model", model);
            requestBody.put("prompt", systemPrompt);
            requestBody.put("stream", false);

            String jsonPayload = objectMapper.writeValueAsString(requestBody);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/generate"))
                    .header("Content-Type", "application/json")
                    .timeout(requestTimeout)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                JsonNode root = objectMapper.readTree(response.body());
                JsonNode responseNode = root.get("response");
                if (responseNode != null && !responseNode.isNull()) {
                    activeMode = "ollama-" + model;
                    return responseNode.asText();
                }
                return "// Ollama response did not contain a 'response' field";
            }

            log.warn("Ollama remediation request failed with HTTP status {}", response.statusCode());
            activeMode = "rule-template";
            return buildTemplateSnippet(attackType);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Remediation patch generation interrupted");
            return "// Remediation patch generation interrupted";
        } catch (Exception e) {
            log.warn("Ollama unavailable for remediation ({}); returning rule template", e.getMessage());
            activeMode = "rule-template";
            return buildTemplateSnippet(attackType);
        }
    }

    private String buildTemplateSnippet(String attackType) {
        String lower = attackType == null ? "" : attackType.toLowerCase(Locale.ROOT);
        String header = "// Deterministic rule template (Ollama offline — configure OLLAMA_BASE_URL for live llama3 generation)\n";
        if (lower.contains("sql")) {
            return header + """
                    // Use parameterized queries via PreparedStatement / Spring Data JPA:
                    @Query("SELECT u FROM User u WHERE u.username = :username")
                    Optional<User> findByUsername(@Param("username") String username);
                    // Reject SQL meta-tokens at the input boundary with Bean Validation (@Pattern).""";
        }
        if (lower.contains("xss") || lower.contains("script")) {
            return header + """
                    // Add Content-Security-Policy & disable unsafe inline scripts in Spring Security:
                    http.headers(h -> h.contentSecurityPolicy(csp ->
                        csp.policyDirectives("default-src 'self'; script-src 'self'; object-src 'none'")));
                    // HTML-encode untrusted input before rendering (e.g., HtmlUtils.htmlEscape).""";
        }
        if (lower.contains("traversal")) {
            return header + """
                    // Canonicalize and confine requested paths to the allowed base directory:
                    Path resolved = baseDir.resolve(userFile).normalize().toAbsolutePath();
                    if (!resolved.startsWith(baseDir.toAbsolutePath().normalize())) {
                        throw new SecurityException("Path traversal blocked");
                    }""";
        }
        if (lower.contains("command")) {
            return header + """
                    // Never invoke a shell string with user input; pass fixed arg arrays + allowlist commands:
                    if (!ALLOWED_COMMANDS.contains(cmd)) throw new IllegalArgumentException("Blocked command");
                    new ProcessBuilder(cmd, sanitizedArg).start();""";
        }
        if (lower.contains("brute") || lower.contains("ssh")) {
            return header + """
                    // Enforce per-IP/account sliding-window rate limiting (e.g., Redis Lua ZSET or Bucket4j)
                    // plus exponential backoff and MFA on admin authentication endpoints.""";
        }
        if (lower.contains("exfiltrat") || lower.contains("database")) {
            return header + """
                    // Require least-privilege RBAC + pagination caps + egress DLP auditing on bulk exports:
                    @PreAuthorize("hasRole('ADMIN')")
                    @GetMapping("/api/export")
                    public Page<RecordDto> export(@RequestParam(defaultValue = "50") @Max(100) int size) { ... }""";
        }
        return header + """
                // Validate and constrain untrusted query payloads in a servlet filter:
                if (BLOCKLIST_PATTERN.matcher(payload).find()) {
                    response.sendError(HttpServletResponse.SC_FORBIDDEN, "Blocked by ChaosShield policy");
                    return;
                }""";
    }
}
