package com.chaosshield.engine.service;

import com.chaosshield.engine.config.RedisConfig;
import com.chaosshield.engine.model.ThreatEvaluationResult;
import io.lettuce.core.RedisAsyncCommandsImpl;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.codec.ByteArrayCodec;
import io.lettuce.core.output.ArrayOutput;
import io.lettuce.core.protocol.CommandArgs;
import io.lettuce.core.protocol.ProtocolKeyword;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Service
public class ThreatSearchService {

    private static final Logger log = LoggerFactory.getLogger(ThreatSearchService.class);
    private static final ProtocolKeyword FT_SEARCH_COMMAND = () -> "FT.SEARCH".getBytes(StandardCharsets.UTF_8);

    private final StringRedisTemplate redisTemplate;
    private final OllamaEmbeddingService embeddingService;
    private final InMemoryThreatStore inMemoryStore;
    private final RedisConfig redisConfig;
    private final String indexName;
    private final boolean fallbackEnabled;

    public ThreatSearchService(
            StringRedisTemplate redisTemplate,
            OllamaEmbeddingService embeddingService,
            InMemoryThreatStore inMemoryStore,
            RedisConfig redisConfig,
            @Value("${chaosshield.redis.index-name:threat_index}") String indexName,
            @Value("${chaosshield.vector.fallback-enabled:true}") boolean fallbackEnabled) {
        this.redisTemplate = redisTemplate;
        this.embeddingService = embeddingService;
        this.inMemoryStore = inMemoryStore;
        this.redisConfig = redisConfig;
        this.indexName = indexName;
        this.fallbackEnabled = fallbackEnabled;
    }

    public String getActiveVectorBackend() {
        return redisConfig.isRedisIndexAvailable() ? "redis-hnsw" : (fallbackEnabled ? "in-memory-fallback" : "unavailable");
    }

    public List<String> scanNeighborhood(String attackDescription) {
        float[] queryVector = embeddingService.getEmbedding(attackDescription);

        if (redisConfig.isRedisIndexAvailable()) {
            try {
                return formatRedisResults(executeKnnSearch(toLittleEndianBytes(queryVector), 3));
            } catch (Exception e) {
                log.warn("Redis vector search unavailable ({}); trying in-memory fallback", e.getMessage());
            }
        }

        if (fallbackEnabled) {
            List<InMemoryThreatStore.MatchResult> matches = inMemoryStore.searchTopK(queryVector, 3);
            if (matches.isEmpty()) {
                return List.of("[RADAR CLEAN] No matching threat profiles found.");
            }
            List<String> formatted = new ArrayList<>();
            formatted.add("[RADAR MATCHES] Total Found: " + matches.size() + " (backend: in-memory-fallback)");
            for (InMemoryThreatStore.MatchResult match : matches) {
                formatted.add("DB Key: SecurityEvent:" + match.signature().id());
                formatted.add("   -> attackType: " + match.signature().attackType());
                formatted.add(String.format(Locale.ROOT, "   -> __threat_vector_score: %.4f", match.cosineDistance()));
            }
            return formatted;
        }

        return List.of("[RADAR UNAVAILABLE] Redis Stack vector index is offline.");
    }

    public ThreatEvaluationResult analyzeAndDecide(String attackDescription, AutomatedDefenseService defenseService) {
        float[] queryVector = embeddingService.getEmbedding(attackDescription);
        double lowestScore = 1.0;
        String matchedAttack = "None";
        String backendUsed = "in-memory-fallback";

        boolean resolvedFromRedis = false;
        if (redisConfig.isRedisIndexAvailable()) {
            try {
                List<Object> rawResults = executeKnnSearch(toLittleEndianBytes(queryVector), 1);
                ParsedTopMatch parsed = parseTopRedisMatch(rawResults);
                lowestScore = parsed.score();
                matchedAttack = parsed.attackType();
                backendUsed = "redis-hnsw";
                resolvedFromRedis = true;
            } catch (Exception e) {
                log.warn("Redis evaluation unavailable ({}); falling back to in-memory 768D store", e.getMessage());
            }
        }

        if (!resolvedFromRedis) {
            if (fallbackEnabled) {
                List<InMemoryThreatStore.MatchResult> matches = inMemoryStore.searchTopK(queryVector, 1);
                if (!matches.isEmpty()) {
                    lowestScore = Math.round(matches.get(0).cosineDistance() * 10000.0) / 10000.0;
                    matchedAttack = matches.get(0).signature().attackType();
                }
                backendUsed = "in-memory-fallback";
            } else {
                ThreatEvaluationResult errorResult = new ThreatEvaluationResult(
                        ThreatEvaluationResult.DefenseAction.ALLOW_TRAFFIC,
                        1.0,
                        "Unknown",
                        "Redis Stack vector index is unavailable and fallback is disabled.",
                        null
                );
                inMemoryStore.recordEvent(attackDescription, errorResult.getAction(), 1.0, "Unknown", "unavailable");
                return errorResult;
            }
        }

        ThreatEvaluationResult result = defenseService.evaluateThreatScore(lowestScore, matchedAttack, attackDescription);
        inMemoryStore.recordEvent(attackDescription, result.getAction(), result.getLowestScore(), result.getMatchedAttackType(), backendUsed);
        return result;
    }

    private record ParsedTopMatch(double score, String attackType) {}

    private List<String> formatRedisResults(List<Object> rawResults) {
        List<String> formattedMatches = new ArrayList<>();
        String totalResults = "0";
        List<?> targetRecordsList = null;

        if (rawResults != null) {
            for (int i = 0; i < rawResults.size() - 1; i++) {
                Object currentItem = rawResults.get(i);
                if (currentItem instanceof byte[] keyBytes) {
                    String dictKey = new String(keyBytes, StandardCharsets.UTF_8);
                    Object nextItem = rawResults.get(i + 1);

                    if ("total_results".equalsIgnoreCase(dictKey)) {
                        totalResults = (nextItem instanceof byte[] valBytes)
                                ? new String(valBytes, StandardCharsets.UTF_8)
                                : String.valueOf(nextItem);
                    } else if ("results".equalsIgnoreCase(dictKey) && nextItem instanceof List<?> list) {
                        targetRecordsList = list;
                    }
                }
            }
        }

        if (targetRecordsList != null && !targetRecordsList.isEmpty()) {
            formattedMatches.add("[RADAR MATCHES] Total Found: " + totalResults + " (backend: redis-hnsw)");
            for (Object recordObj : targetRecordsList) {
                if (recordObj instanceof List<?> recordFields) {
                    for (int j = 0; j < recordFields.size() - 1; j++) {
                        Object fieldKeyObj = recordFields.get(j);
                        if (fieldKeyObj instanceof byte[] fieldKeyBytes) {
                            String fieldKey = new String(fieldKeyBytes, StandardCharsets.UTF_8);
                            Object fieldValObj = recordFields.get(j + 1);

                            if ("id".equalsIgnoreCase(fieldKey) && fieldValObj instanceof byte[] idBytes) {
                                formattedMatches.add("DB Key: " + new String(idBytes, StandardCharsets.UTF_8));
                            } else if ("extra_attributes".equalsIgnoreCase(fieldKey) && fieldValObj instanceof List<?> attributes) {
                                for (int k = 0; k < attributes.size() - 1; k += 2) {
                                    Object attrK = attributes.get(k);
                                    Object attrV = attributes.get(k + 1);
                                    if (attrK instanceof byte[] attrKeyBytes && attrV instanceof byte[] attrValBytes) {
                                        String attrName = new String(attrKeyBytes, StandardCharsets.UTF_8);
                                        if (!"threat_vector".equals(attrName)) {
                                            formattedMatches.add("   -> " + attrName + ": " + new String(attrValBytes, StandardCharsets.UTF_8));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            formattedMatches.add("[RADAR CLEAN] No matching threat profiles found.");
        }
        return formattedMatches;
    }

    private ParsedTopMatch parseTopRedisMatch(List<Object> rawResults) {
        double lowestScore = 1.0;
        String matchedAttack = "None";

        if (rawResults != null) {
            for (int i = 0; i < rawResults.size() - 1; i++) {
                Object currentItem = rawResults.get(i);
                Object nextItem = rawResults.get(i + 1);

                if (currentItem instanceof byte[] keyBytes) {
                    String dictKey = new String(keyBytes, StandardCharsets.UTF_8);

                    if ("results".equalsIgnoreCase(dictKey) && nextItem instanceof List<?> resultsList) {
                        if (!resultsList.isEmpty() && resultsList.get(0) instanceof List<?> recordFields) {
                            for (int j = 0; j < recordFields.size() - 1; j++) {
                                Object fieldKeyObj = recordFields.get(j);
                                Object fieldValObj = recordFields.get(j + 1);

                                if (fieldKeyObj instanceof byte[] fieldKeyBytes
                                        && "extra_attributes".equalsIgnoreCase(new String(fieldKeyBytes, StandardCharsets.UTF_8))
                                        && fieldValObj instanceof List<?> attributes) {
                                    for (int k = 0; k < attributes.size() - 1; k += 2) {
                                        Object kObj = attributes.get(k);
                                        Object vObj = attributes.get(k + 1);
                                        if (kObj instanceof byte[] attrKeyBytes && vObj instanceof byte[] attrValBytes) {
                                            String attrKey = new String(attrKeyBytes, StandardCharsets.UTF_8);
                                            String attrVal = new String(attrValBytes, StandardCharsets.UTF_8);

                                            if ("__threat_vector_score".equals(attrKey)) {
                                                lowestScore = parseScore(attrVal, lowestScore);
                                            } else if ("attackType".equals(attrKey)) {
                                                matchedAttack = attrVal;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return new ParsedTopMatch(lowestScore, matchedAttack);
    }

    @SuppressWarnings("unchecked")
    private List<Object> executeKnnSearch(byte[] queryVectorBytes, int topK) {
        return redisTemplate.execute((RedisCallback<List<Object>>) connection -> {
            RedisAsyncCommandsImpl<byte[], byte[]> commands =
                    (RedisAsyncCommandsImpl<byte[], byte[]>) connection.getNativeConnection();
            StatefulRedisConnection<byte[], byte[]> nativeConn = commands.getStatefulConnection();
            ArrayOutput<byte[], byte[]> output = new ArrayOutput<>(ByteArrayCodec.INSTANCE);

            CommandArgs<byte[], byte[]> args = new CommandArgs<>(ByteArrayCodec.INSTANCE)
                    .add(indexName)
                    .add("(*)=>[KNN " + topK + " @threat_vector $query_vector]")
                    .add("PARAMS").add("2").add("query_vector").add(queryVectorBytes)
                    .add("SORTBY").add("__threat_vector_score")
                    .add("DIALECT").add("2");

            nativeConn.sync().dispatch(FT_SEARCH_COMMAND, output, args);
            return output.get();
        });
    }

    private byte[] toLittleEndianBytes(float[] coordinates) {
        byte[] vectorBytes = new byte[coordinates.length * Float.BYTES];
        ByteBuffer.wrap(vectorBytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().put(coordinates);
        return vectorBytes;
    }

    private double parseScore(String value, double fallback) {
        try {
            return Double.parseDouble(value);
        } catch (NumberFormatException e) {
            log.warn("Could not parse vector similarity score '{}'", value);
            return fallback;
        }
    }
}
