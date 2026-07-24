package com.chaosshield.engine.consumer;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Service;

@Service
public class ThreatKafkaConsumer {

    private final ThreatSearchService searchService;
    private final AutomatedDefenseService defenseService;

    public ThreatKafkaConsumer(ThreatSearchService searchService, AutomatedDefenseService defenseService) {
        this.searchService = searchService;
        this.defenseService = defenseService;
    }

    @KafkaListener(topics = "security-logs", groupId = "chaos-shield-group")
    public void consumeLog(String incomingLog) {
        System.out.println("📩 [KAFKA EVENT LOGGED] " + incomingLog);

        // 1. Send log to AI (Ollama -> 768D Vector -> Redis KNN)
        ThreatEvaluationResult result = searchService.analyzeAndDecide(incomingLog, defenseService);

        // 2. Print automated action
        System.out.println("🤖 [AI DEFENSE RESULT] " + result.getMessage());
    }
}