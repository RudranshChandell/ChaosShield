package com.chaosshield.engine.consumer;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Service;

@Service
public class ThreatKafkaConsumer {

    private static final Logger log = LoggerFactory.getLogger(ThreatKafkaConsumer.class);

    private final ThreatSearchService searchService;
    private final AutomatedDefenseService defenseService;

    public ThreatKafkaConsumer(ThreatSearchService searchService, AutomatedDefenseService defenseService) {
        this.searchService = searchService;
        this.defenseService = defenseService;
    }

    @KafkaListener(
            topics = "${chaosshield.kafka.topics.security-logs:security-logs}",
            groupId = "${chaosshield.kafka.consumer.security-logs-group:chaos-shield-group}")
    public void consumeLog(String incomingLog) {
        if (incomingLog == null || incomingLog.isBlank()) {
            log.warn("Ignoring empty security log message");
            return;
        }

        log.debug("Security log received for evaluation");
        ThreatEvaluationResult result = searchService.analyzeAndDecide(incomingLog, defenseService);
        log.info("AI defense result: action={}, attackType={}, score={}",
                result.getAction(), result.getMatchedAttackType(), result.getLowestScore());
    }
}
