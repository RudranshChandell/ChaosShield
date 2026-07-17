package com.chaosshield.engine.producer;

import com.chaosshield.engine.model.ContainerSecurityEvent;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import java.time.Instant;
import java.util.UUID;

@Component
public class ThreatSimulator {

    // The tool Spring gives us to easily push data onto the Kafka conveyor belt
    private final KafkaTemplate kafkaTemplate;

    public ThreatSimulator(KafkaTemplate kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    // Runs automatically every 5000 milliseconds (5 seconds)
    @Scheduled(fixedRate = 5000)
    public void simulateAttack() {
        ContainerSecurityEvent mockAttack = new ContainerSecurityEvent(
                "SEC-" + UUID.randomUUID().toString().substring(0, 5).toUpperCase(),
                Instant.now().toString(),
                "DATA_EXFILTRATION",
                "prod-payment-service-" + (int)(Math.random() * 9000 + 1000),
                "10.244.0.5",
                "198.51.100.42",
                (long) (Math.random() * 5000000 + 1000000) // Random bytes leaked
        );

        // Send the DTO payload over the Kafka highway
        kafkaTemplate.send("container-security-alerts", mockAttack.eventId(), mockAttack);
    }
}