package com.chaosshield.engine.consumer;

import com.chaosshield.engine.entity.SecurityEventDocument;
import com.chaosshield.engine.model.ContainerSecurityEvent;
import com.chaosshield.engine.repository.SecurityEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Service;

@Service
public class SecurityEventConsumer {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventConsumer.class);
    private final SecurityEventRepository repository;

    // Inject our database shovel (Repository)
    public SecurityEventConsumer(SecurityEventRepository repository) {
        this.repository = repository;
    }

    @KafkaListener(topics = "container-security-alerts", groupId = "chaosshield-engine-group")
    public void consume(ContainerSecurityEvent event) {
        log.info("🚨 THREAT DETECTED! Ingesting Event: {}", event.eventId());

        // 1. Convert our network DTO into a Database Document
        SecurityEventDocument document = new SecurityEventDocument(
                event.eventId(),
                event.timestamp(),
                event.attackType(),
                event.containerId(),
                event.destinationIp(),
                event.bytesTransferred()
        );

        // 2. Shove it into Redis memory instantly!
        repository.save(document);
        log.info("💾 Successfully persisted threat details to Redis memory cluster.");
    }
}