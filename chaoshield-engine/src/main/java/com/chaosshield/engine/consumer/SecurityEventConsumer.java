package com.chaosshield.engine.consumer;

import com.chaosshield.engine.service.ThreatSearchService;
import com.chaosshield.engine.service.ThreatVectorService;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;
import java.util.UUID;

@Component
public class SecurityEventConsumer {

    private final ThreatVectorService threatVectorService;
    private final ThreatSearchService threatSearchService;

    // Inject both the saver service and the hunter service
    public SecurityEventConsumer(ThreatVectorService threatVectorService, ThreatSearchService threatSearchService) {
        this.threatVectorService = threatVectorService;
        this.threatSearchService = threatSearchService;
    }

    @KafkaListener(topics = "k8s-security-events", groupId = "chaosshield-engine-group-v2")
    public void consumeThreatEvent(String message) {
        String attackType = message.toUpperCase().trim();
        String uniqueId = UUID.randomUUID().toString();

        System.out.println("\n🚨 [KAFKA CONSUME] New Threat Alert Arrived: " + attackType);

        // 1. Plot and save it to the AI grid database
        threatVectorService.convertAndSaveThreat(uniqueId, attackType);

        // 2. 🚀 Hunt for the top 3 closest historical matches instantly!
        threatSearchService.scanNeighborhood(attackType);
    }
}