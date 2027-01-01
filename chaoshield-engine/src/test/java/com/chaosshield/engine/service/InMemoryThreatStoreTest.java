package com.chaosshield.engine.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemoryThreatStoreTest {

    @Test
    void ranksMatchingAttackSignaturesCloserThanBenignTraffic() {
        OllamaEmbeddingService embedding = new OllamaEmbeddingService(
                "http://localhost:11434", "nomic-embed-text", 2, 5, 768, false, true
        );
        InMemoryThreatStore store = new InMemoryThreatStore();
        store.save("101", "Unauthorized SQL injection attempt on user login SELECT UNION DROP TABLE", "seed",
                embedding.computeHashedEmbedding("Unauthorized SQL injection attempt on user login SELECT UNION DROP TABLE"));
        store.save("102", "Exfiltrating sensitive customer database dump files via HTTP curl", "seed",
                embedding.computeHashedEmbedding("Exfiltrating sensitive customer database dump files via HTTP curl"));

        float[] sqliQuery = embedding.computeHashedEmbedding("' OR 1=1; DROP TABLE users --");
        List<InMemoryThreatStore.MatchResult> sqliMatches = store.searchTopK(sqliQuery, 1);
        assertFalse(sqliMatches.isEmpty());
        assertEquals("101", sqliMatches.get(0).signature().id());

        float[] benignQuery = embedding.computeHashedEmbedding("browse winter jackets catalog page two");
        List<InMemoryThreatStore.MatchResult> benignMatches = store.searchTopK(benignQuery, 1);
        assertTrue(benignMatches.get(0).cosineDistance() > 0.50);
    }

    @Test
    void recordsAndCapsRecentEvents() {
        InMemoryThreatStore store = new InMemoryThreatStore();
        store.recordEvent("test payload", com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction.ALLOW_TRAFFIC, 0.91, "None", "in-memory-fallback");
        assertEquals(1, store.getRecentEvents().size());
        assertEquals(0.91, store.getRecentEvents().get(0).score());
    }
}
