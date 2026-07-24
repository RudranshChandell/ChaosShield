package com.chaosshield.engine.service;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import org.springframework.stereotype.Service;

@Service
public class AutomatedDefenseService {

    private static final double BLOCK_THRESHOLD = 0.38;
    private static final double AUDIT_THRESHOLD = 0.50;

    private final AutoRemediationService remediationService;

    public AutomatedDefenseService(AutoRemediationService remediationService) {
        this.remediationService = remediationService;
    }

    public ThreatEvaluationResult evaluateThreatScore(double topScore, String attackType, String userPayload) {

        if (topScore <= BLOCK_THRESHOLD) {
            // Generate automated patch via Ollama
            String generatedPatch = remediationService.generateFixSnippet(attackType, userPayload);

            return new ThreatEvaluationResult(
                    DefenseAction.BLOCK_IMMEDIATELY,
                    topScore,
                    attackType,
                    "🛑 [AUTOMATED BLOCK] Matched attack vector '" + attackType + "' with score " + topScore,
                    generatedPatch
            );
        } else if (topScore <= AUDIT_THRESHOLD) {
            return new ThreatEvaluationResult(
                    DefenseAction.FLAG_FOR_AUDIT,
                    topScore,
                    attackType,
                    "⚠️ [FLAGGED FOR AUDIT] Similar traits to '" + attackType + "' with score " + topScore,
                    null
            );
        } else {
            return new ThreatEvaluationResult(
                    DefenseAction.ALLOW_TRAFFIC,
                    topScore,
                    attackType,
                    "✅ [TRAFFIC ALLOWED] Score: " + topScore,
                    null
            );
        }
    }
}