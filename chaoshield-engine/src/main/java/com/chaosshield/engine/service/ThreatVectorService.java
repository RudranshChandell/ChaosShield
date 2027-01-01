package com.chaosshield.engine.service;

import com.chaosshield.engine.config.RedisConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

@Service
public class ThreatVectorService {

    private static final Logger log = LoggerFactory.getLogger(ThreatVectorService.class);

    private final StringRedisTemplate redisTemplate;
    private final OllamaEmbeddingService embeddingService;
    private final InMemoryThreatStore inMemoryStore;
    private final RedisConfig redisConfig;
    private final boolean fallbackEnabled;

    public ThreatVectorService(
            StringRedisTemplate redisTemplate,
            OllamaEmbeddingService embeddingService,
            InMemoryThreatStore inMemoryStore,
            RedisConfig redisConfig,
            @Value("${chaosshield.vector.fallback-enabled:true}") boolean fallbackEnabled) {
        this.redisTemplate = redisTemplate;
        this.embeddingService = embeddingService;
        this.inMemoryStore = inMemoryStore;
        this.redisConfig = redisConfig;
        this.fallbackEnabled = fallbackEnabled;
    }

    /**
     * Converts a threat description into an embedding vector and saves it into Redis Stack (when available)
     * and the in-memory fallback store (when enabled).
     */
    public String convertAndSaveThreat(String eventId, String attackType) {
        return convertAndSaveThreat(eventId, attackType, "runtime");
    }

    public String convertAndSaveThreat(String eventId, String attackType, String source) {
        float[] coordinates = embeddingService.getEmbedding(attackType);

        if (fallbackEnabled) {
            inMemoryStore.save(eventId, attackType, source, coordinates);
        }

        if (redisConfig.isRedisIndexAvailable()) {
            try {
                byte[] vectorBytes = new byte[coordinates.length * Float.BYTES];
                ByteBuffer.wrap(vectorBytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().put(coordinates);

                String redisKey = "SecurityEvent:" + eventId;
                redisTemplate.execute((RedisCallback<Object>) connection -> {
                    byte[] keyBytes = redisKey.getBytes(StandardCharsets.UTF_8);
                    connection.hashCommands().hSet(
                            keyBytes,
                            "attackType".getBytes(StandardCharsets.UTF_8),
                            attackType.getBytes(StandardCharsets.UTF_8)
                    );
                    connection.hashCommands().hSet(
                            keyBytes,
                            "threat_vector".getBytes(StandardCharsets.UTF_8),
                            vectorBytes
                    );
                    return null;
                });
                log.info("Indexed threat event '{}' in Redis HNSW with {}-dimensional vector", eventId, coordinates.length);
                return "redis-hnsw";
            } catch (Exception e) {
                log.warn("Could not save threat '{}' to Redis ({}); stored in memory fallback", eventId, e.getMessage());
            }
        }

        log.info("Indexed threat event '{}' in in-memory 768D cosine store ({} dims)", eventId, coordinates.length);
        return "in-memory-fallback";
    }
}
