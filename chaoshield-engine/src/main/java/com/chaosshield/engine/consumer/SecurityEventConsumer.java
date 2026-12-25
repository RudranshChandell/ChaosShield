package com.chaosshield.engine.consumer;

import com.chaosshield.engine.service.ThreatSearchService;
import com.chaosshield.engine.service.ThreatVectorService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
public class SecurityEventConsumer {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventConsumer.class);

    private final ThreatVectorService threatVectorService;
    private final ThreatSearchService threatSearchService;

    public SecurityEventConsumer(ThreatVectorService threatVectorService, ThreatSearchService threatSearchService) {
        this.threatVectorService = threatVectorService;
        this.threatSearchService = threatSearchService;
    }

    @KafkaListener(
            topics = "${chaosshield.kafka.topics.security-events:k8s-security-events}",
            groupId = "${chaosshield.kafka.consumer.security-events-group:chaosshield-engine-group}")
    public void consumeThreatEvent(String message) {
        if (message == null || message.isBlank()) {
            log.warn("Ignoring empty security event message");
            return;
        }

        String attackType = message.toUpperCase().trim();
        String uniqueId = UUID.randomUUID().toString();

        log.info("New threat alert received: {}", attackType);

        threatVectorService.convertAndSaveThreat(uniqueId, attackType);
        threatSearchService.scanNeighborhood(attackType);
    }
}
