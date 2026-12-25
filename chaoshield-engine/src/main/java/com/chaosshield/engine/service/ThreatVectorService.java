package com.chaosshield.engine.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

    public ThreatVectorService(StringRedisTemplate redisTemplate, OllamaEmbeddingService embeddingService) {
        this.redisTemplate = redisTemplate;
        this.embeddingService = embeddingService;
    }

    /**
     * Converts a threat description into an embedding vector and saves it into Redis.
     */
    public void convertAndSaveThreat(String eventId, String attackType) {
        float[] coordinates = embeddingService.getEmbedding(attackType);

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

        log.info("Indexed threat event '{}' with {}-dimensional vector", eventId, coordinates.length);
    }
}
