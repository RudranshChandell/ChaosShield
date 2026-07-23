package com.chaosshield.engine.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import jakarta.annotation.PostConstruct;

@Configuration
public class RedisConfig {

    private final StringRedisTemplate redisTemplate;

    public RedisConfig(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @PostConstruct
    public void init() {
        try {
            // Drop existing old index if it exists
            try {
                redisTemplate.execute((RedisCallback<Object>) (connection) -> {
                    connection.execute("FT.DROPINDEX", "threat_index".getBytes());
                    return null;
                });
            } catch (Exception ignored) {}

            // Create index with 768 dimensions for AI models
            redisTemplate.execute((RedisCallback<Object>) (connection) -> {
                connection.execute("FT.CREATE", "threat_index".getBytes(),
                        "ON".getBytes(), "HASH".getBytes(),
                        "PREFIX".getBytes(), "1".getBytes(), "SecurityEvent:".getBytes(),
                        "SCHEMA".getBytes(),
                        "attackType".getBytes(), "TEXT".getBytes(),
                        "threat_vector".getBytes(), "VECTOR".getBytes(), "HNSW".getBytes(), "6".getBytes(),
                        "TYPE".getBytes(), "FLOAT32".getBytes(),
                        "DIM".getBytes(), "768".getBytes(),
                        "DISTANCE_METRIC".getBytes(), "COSINE".getBytes()
                );
                return null;
            });
            System.out.println("✅ [REDIS INDEX] Created threat_index with 768 dimensions.");
        } catch (Exception e) {
            System.err.println("⚠️ Could not initialize index: " + e.getMessage());
        }
    }
}