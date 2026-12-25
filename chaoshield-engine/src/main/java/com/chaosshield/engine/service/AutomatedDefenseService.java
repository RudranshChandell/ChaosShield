package com.chaosshield.engine.service;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class AutomatedDefenseService {

    private final double blockThreshold;
    private final double auditThreshold;
    private final AutoRemediationService remediationService;

    public AutomatedDefenseService(
            AutoRemediationService remediationService,
            @Value("${chaosshield.defense.block-threshold:0.38}") double blockThreshold,
            @Value("${chaosshield.defense.audit-threshold:0.50}") double auditThreshold) {
        this.remediationService = remediationService;
        this.blockThreshold = blockThreshold;
        this.auditThreshold = auditThreshold;
    }

    public ThreatEvaluationResult evaluateThreatScore(double topScore, String attackType, String userPayload) {
        if (topScore <= blockThreshold) {
            String generatedPatch = remediationService.generateFixSnippet(attackType, userPayload);

            return new ThreatEvaluationResult(
                    DefenseAction.BLOCK_IMMEDIATELY,
                    topScore,
                    attackType,
                    "[AUTOMATED BLOCK] Matched attack vector '" + attackType + "' with score " + topScore,
                    generatedPatch
            );
        } else if (topScore <= auditThreshold) {
            return new ThreatEvaluationResult(
                    DefenseAction.FLAG_FOR_AUDIT,
                    topScore,
                    attackType,
                    "[FLAGGED FOR AUDIT] Similar traits to '" + attackType + "' with score " + topScore,
                    null
            );
        } else {
            return new ThreatEvaluationResult(
                    DefenseAction.ALLOW_TRAFFIC,
                    topScore,
                    attackType,
                    "[TRAFFIC ALLOWED] Score: " + topScore,
                    null
            );
        }
    }
}
