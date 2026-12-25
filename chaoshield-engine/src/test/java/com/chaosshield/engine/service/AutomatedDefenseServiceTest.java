package com.chaosshield.engine.service;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class AutomatedDefenseServiceTest {

    @Test
    void blocksImmediatelyAndGeneratesPatchWhenScoreWithinBlockThreshold() {
        AutoRemediationService remediation = mock(AutoRemediationService.class);
        when(remediation.generateFixSnippet("SQL_INJECTION", "' OR 1=1 --"))
                .thenReturn("// patch snippet");

        AutomatedDefenseService service = new AutomatedDefenseService(remediation, 0.38, 0.50);
        ThreatEvaluationResult result = service.evaluateThreatScore(0.25, "SQL_INJECTION", "' OR 1=1 --");

        assertEquals(DefenseAction.BLOCK_IMMEDIATELY, result.getAction());
        assertEquals(0.25, result.getLowestScore());
        assertEquals("SQL_INJECTION", result.getMatchedAttackType());
        assertEquals("// patch snippet", result.getAutoPatchCode());
        verify(remediation).generateFixSnippet("SQL_INJECTION", "' OR 1=1 --");
    }

    @Test
    void flagsForAuditWithoutCallingRemediationWhenScoreWithinAuditThreshold() {
        AutoRemediationService remediation = mock(AutoRemediationService.class);
        AutomatedDefenseService service = new AutomatedDefenseService(remediation, 0.38, 0.50);

        ThreatEvaluationResult result = service.evaluateThreatScore(0.45, "DATA_EXFILTRATION", "download");

        assertEquals(DefenseAction.FLAG_FOR_AUDIT, result.getAction());
        assertNull(result.getAutoPatchCode());
        verifyNoInteractions(remediation);
    }

    @Test
    void allowsTrafficWhenScoreExceedsAuditThreshold() {
        AutoRemediationService remediation = mock(AutoRemediationService.class);
        AutomatedDefenseService service = new AutomatedDefenseService(remediation, 0.38, 0.50);

        ThreatEvaluationResult result = service.evaluateThreatScore(0.85, "None", "hello");

        assertEquals(DefenseAction.ALLOW_TRAFFIC, result.getAction());
        assertNull(result.getAutoPatchCode());
        verifyNoInteractions(remediation);
    }
}
