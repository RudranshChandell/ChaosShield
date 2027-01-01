package com.chaosshield.engine.config;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.nio.charset.StandardCharsets;

@Configuration
public class RedisConfig {

    private static final Logger log = LoggerFactory.getLogger(RedisConfig.class);

    private final StringRedisTemplate redisTemplate;
    private final String indexName;
    private final int vectorDim;
    private final boolean recreateIndex;
    private volatile boolean redisIndexAvailable = false;

    public RedisConfig(
            StringRedisTemplate redisTemplate,
            @Value("${chaosshield.redis.index-name:threat_index}") String indexName,
            @Value("${chaosshield.redis.vector-dim:768}") int vectorDim,
            @Value("${chaosshield.redis.recreate-index:false}") boolean recreateIndex) {
        this.redisTemplate = redisTemplate;
        this.indexName = indexName;
        this.vectorDim = vectorDim;
        this.recreateIndex = recreateIndex;
    }

    @PostConstruct
    public void init() {
        try {
            if (recreateIndex) {
                try {
                    redisTemplate.execute((RedisCallback<Object>) connection -> {
                        connection.execute("FT.DROPINDEX", indexName.getBytes(StandardCharsets.UTF_8));
                        return null;
                    });
                    log.info("Dropped existing Redis vector index '{}'", indexName);
                } catch (Exception e) {
                    log.debug("No existing index '{}' to drop: {}", indexName, e.getMessage());
                }
            }

            redisTemplate.execute((RedisCallback<Object>) connection -> {
                connection.execute("FT.CREATE", indexName.getBytes(StandardCharsets.UTF_8),
                        "ON".getBytes(StandardCharsets.UTF_8), "HASH".getBytes(StandardCharsets.UTF_8),
                        "PREFIX".getBytes(StandardCharsets.UTF_8), "1".getBytes(StandardCharsets.UTF_8), "SecurityEvent:".getBytes(StandardCharsets.UTF_8),
                        "SCHEMA".getBytes(StandardCharsets.UTF_8),
                        "attackType".getBytes(StandardCharsets.UTF_8), "TEXT".getBytes(StandardCharsets.UTF_8),
                        "threat_vector".getBytes(StandardCharsets.UTF_8), "VECTOR".getBytes(StandardCharsets.UTF_8), "HNSW".getBytes(StandardCharsets.UTF_8), "6".getBytes(StandardCharsets.UTF_8),
                        "TYPE".getBytes(StandardCharsets.UTF_8), "FLOAT32".getBytes(StandardCharsets.UTF_8),
                        "DIM".getBytes(StandardCharsets.UTF_8), String.valueOf(vectorDim).getBytes(StandardCharsets.UTF_8),
                        "DISTANCE_METRIC".getBytes(StandardCharsets.UTF_8), "COSINE".getBytes(StandardCharsets.UTF_8)
                );
                return null;
            });
            redisIndexAvailable = true;
            log.info("Created Redis vector index '{}' with {} dimensions", indexName, vectorDim);
        } catch (Exception e) {
            String message = e.getMessage() != null ? e.getMessage() : "";
            if (message.toLowerCase().contains("index already exists")) {
                redisIndexAvailable = true;
                log.info("Redis vector index '{}' already exists; skipping creation", indexName);
            } else {
                redisIndexAvailable = false;
                log.warn("Redis Stack vector index '{}' unavailable ({}); falling back to in-memory 768D cosine store if enabled", indexName, message);
            }
        }
    }

    public boolean isRedisIndexAvailable() {
        return redisIndexAvailable;
    }

    public String getIndexName() {
        return indexName;
    }

    public int getVectorDim() {
        return vectorDim;
    }
}
