package com.chaosshield.engine.controller;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutoRemediationService;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.InMemoryThreatStore;
import com.chaosshield.engine.service.OllamaEmbeddingService;
import com.chaosshield.engine.service.ThreatSearchService;
import com.chaosshield.engine.service.ThreatVectorService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/threats")
public class ThreatController {

    private final ThreatSearchService threatSearchService;
    private final AutomatedDefenseService automatedDefenseService;
    private final ThreatVectorService threatVectorService;
    private final InMemoryThreatStore inMemoryStore;
    private final OllamaEmbeddingService embeddingService;
    private final AutoRemediationService remediationService;
    private final double blockThreshold;
    private final double auditThreshold;
    private final boolean kafkaEnabled;

    public ThreatController(ThreatSearchService threatSearchService, AutomatedDefenseService automatedDefenseService) {
        this(threatSearchService, automatedDefenseService, null, null, null, null, 0.38, 0.50, true);
    }

    @Autowired
    public ThreatController(
            ThreatSearchService threatSearchService,
            AutomatedDefenseService automatedDefenseService,
            ThreatVectorService threatVectorService,
            InMemoryThreatStore inMemoryStore,
            OllamaEmbeddingService embeddingService,
            AutoRemediationService remediationService,
            @Value("${chaosshield.defense.block-threshold:0.38}") double blockThreshold,
            @Value("${chaosshield.defense.audit-threshold:0.50}") double auditThreshold,
            @Value("${spring.kafka.listener.auto-startup:true}") boolean kafkaEnabled) {
        this.threatSearchService = threatSearchService;
        this.automatedDefenseService = automatedDefenseService;
        this.threatVectorService = threatVectorService;
        this.inMemoryStore = inMemoryStore;
        this.embeddingService = embeddingService;
        this.remediationService = remediationService;
        this.blockThreshold = blockThreshold;
        this.auditThreshold = auditThreshold;
        this.kafkaEnabled = kafkaEnabled;
    }

    @GetMapping("/search")
    public List<String> searchThreatPatterns(
            @RequestParam(value = "type", defaultValue = "DATA_EXFILTRATION") String type) {
        if (type == null || type.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Query parameter 'type' must not be blank");
        }
        return threatSearchService.scanNeighborhood(type);
    }

    @GetMapping("/evaluate")
    public ThreatEvaluationResult evaluateIncomingRequest(@RequestParam(value = "prompt") String prompt) {
        if (prompt == null || prompt.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Query parameter 'prompt' must not be blank");
        }
        return threatSearchService.analyzeAndDecide(prompt, automatedDefenseService);
    }

    @PostMapping("/evaluate")
    public ThreatEvaluationResult evaluateIncomingPost(@RequestBody Map<String, String> body) {
        String prompt = body == null ? null : body.get("prompt");
        if (prompt == null || prompt.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Field 'prompt' must not be blank");
        }
        return threatSearchService.analyzeAndDecide(prompt, automatedDefenseService);
    }

    @GetMapping("/status")
    public Map<String, Object> status() {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", "UP");
        res.put("service", "chaosshield-engine");
        res.put("vectorBackend", threatSearchService.getActiveVectorBackend());
        res.put("embeddingMode", embeddingService != null ? embeddingService.getActiveMode() : "unknown");
        res.put("remediationMode", remediationService != null ? remediationService.getActiveMode() : "unknown");
        res.put("kafkaEnabled", kafkaEnabled);
        res.put("blockThreshold", blockThreshold);
        res.put("auditThreshold", auditThreshold);
        res.put("indexedSignatures", inMemoryStore != null ? inMemoryStore.countSignatures() : 0);
        res.put("checkedAt", Instant.now().toString());
        return res;
    }

    @GetMapping("/signatures")
    public List<Map<String, Object>> listSignatures() {
        return inMemoryStore != null ? inMemoryStore.listSignatures() : List.of();
    }

    @PostMapping("/signatures")
    public Map<String, Object> ingestSignature(@RequestBody Map<String, String> body) {
        String attackType = body == null ? null : body.get("attackType");
        if (attackType == null || attackType.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Field 'attackType' must not be blank");
        }
        if (threatVectorService == null) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Vector ingestion service unavailable");
        }
        String id = UUID.randomUUID().toString().substring(0, 8);
        String storedIn = threatVectorService.convertAndSaveThreat(id, attackType.trim(), "user");
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("id", id);
        res.put("attackType", attackType.trim());
        res.put("source", "user");
        res.put("storedIn", storedIn);
        return res;
    }

    @GetMapping("/events")
    public List<InMemoryThreatStore.ThreatEventRecord> recentEvents() {
        return inMemoryStore != null ? inMemoryStore.getRecentEvents() : List.of();
    }
}
