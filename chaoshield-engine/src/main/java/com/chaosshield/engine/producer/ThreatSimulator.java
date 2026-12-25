package com.chaosshield.engine.producer;

import com.chaosshield.engine.model.ContainerSecurityEvent;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.UUID;

@Component
@ConditionalOnProperty(name = "chaosshield.simulator.enabled", havingValue = "true", matchIfMissing = false)
public class ThreatSimulator {

    private final KafkaTemplate<String, ContainerSecurityEvent> kafkaTemplate;
    private final String alertsTopic;

    public ThreatSimulator(
            KafkaTemplate<String, ContainerSecurityEvent> kafkaTemplate,
            @Value("${chaosshield.kafka.topics.alerts:container-security-alerts}") String alertsTopic) {
        this.kafkaTemplate = kafkaTemplate;
        this.alertsTopic = alertsTopic;
    }

    @Scheduled(fixedRateString = "${chaosshield.simulator.interval-ms:5000}")
    public void simulateAttack() {
        ContainerSecurityEvent mockAttack = new ContainerSecurityEvent(
                "SEC-" + UUID.randomUUID().toString().substring(0, 5).toUpperCase(),
                Instant.now().toString(),
                "DATA_EXFILTRATION",
                "prod-payment-service-" + (int) (Math.random() * 9000 + 1000),
                "10.244.0.5",
                "198.51.100.42",
                (long) (Math.random() * 5000000 + 1000000)
        );

        kafkaTemplate.send(alertsTopic, mockAttack.eventId(), mockAttack);
    }
}
