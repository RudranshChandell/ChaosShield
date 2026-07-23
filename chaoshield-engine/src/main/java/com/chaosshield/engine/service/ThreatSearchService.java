package com.chaosshield.engine.service;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import io.lettuce.core.RedisAsyncCommandsImpl;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.codec.ByteArrayCodec;
import io.lettuce.core.output.ArrayOutput;
import io.lettuce.core.protocol.CommandArgs;
import io.lettuce.core.protocol.ProtocolKeyword;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

@Service
public class ThreatSearchService {

    private final StringRedisTemplate redisTemplate;
    private final OllamaEmbeddingService embeddingService;

    public ThreatSearchService(StringRedisTemplate redisTemplate, OllamaEmbeddingService embeddingService) {
        this.redisTemplate = redisTemplate;
        this.embeddingService = embeddingService;
    }

    @SuppressWarnings("unchecked")
    public List<String> scanNeighborhood(String attackDescription) {
        List<String> formattedMatches = new ArrayList<>();

        // 🧠 Real AI Step: Request coordinates from local Ollama model
        float[] searchCoordinates = embeddingService.getEmbedding(attackDescription);

        byte[] queryVectorBytes = new byte[searchCoordinates.length * 4];
        ByteBuffer.wrap(queryVectorBytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().put(searchCoordinates);

        System.out.println("🔍 [AI RADAR] Querying index grid for matches closest to: " + attackDescription);

        try {
            List<Object> rawResults = redisTemplate.execute((RedisCallback<List<Object>>) connection -> {
                RedisAsyncCommandsImpl<byte[], byte[]> lettuceCommands =
                        (RedisAsyncCommandsImpl<byte[], byte[]>) connection.getNativeConnection();

                StatefulRedisConnection<byte[], byte[]> nativeConn = lettuceCommands.getStatefulConnection();
                ArrayOutput<byte[], byte[]> output = new ArrayOutput<>(ByteArrayCodec.INSTANCE);

                CommandArgs<byte[], byte[]> args = new CommandArgs<>(ByteArrayCodec.INSTANCE)
                        .add("threat_index")
                        .add("(*)=>[KNN 3 @threat_vector $query_vector]")
                        .add("PARAMS").add("2").add("query_vector").add(queryVectorBytes)
                        .add("DIALECT").add("2");

                ProtocolKeyword searchCommand = new ProtocolKeyword() {
                    @Override
                    public byte[] getBytes() { return "FT.SEARCH".getBytes(); }
                    @Override
                    public String name() { return "FT.SEARCH"; }
                };

                nativeConn.sync().dispatch(searchCommand, output, args);
                return output.get();
            });

            String totalResults = "0";
            List<?> targetRecordsList = null;

            for (int i = 0; i < rawResults.size() - 1; i++) {
                Object currentItem = rawResults.get(i);
                if (currentItem instanceof byte[]) {
                    String dictKey = new String((byte[]) currentItem);
                    Object nextItem = rawResults.get(i + 1);

                    if ("total_results".equalsIgnoreCase(dictKey)) {
                        totalResults = (nextItem instanceof byte[]) ? new String((byte[]) nextItem) : String.valueOf(nextItem);
                    } else if ("results".equalsIgnoreCase(dictKey) && nextItem instanceof List) {
                        targetRecordsList = (List<?>) nextItem;
                    }
                }
            }

            if (targetRecordsList != null && !targetRecordsList.isEmpty()) {
                formattedMatches.add("🎯 [RADAR MATCHES] Total Found: " + totalResults);

                for (Object recordObj : targetRecordsList) {
                    if (recordObj instanceof List) {
                        List<?> recordFields = (List<?>) recordObj;
                        for (int j = 0; j < recordFields.size() - 1; j++) {
                            Object fieldKeyObj = recordFields.get(j);
                            if (fieldKeyObj instanceof byte[]) {
                                String fieldKey = new String((byte[]) fieldKeyObj);
                                Object fieldValObj = recordFields.get(j + 1);

                                if ("id".equalsIgnoreCase(fieldKey) && fieldValObj instanceof byte[]) {
                                    formattedMatches.add("📂 DB Key: " + new String((byte[]) fieldValObj));
                                } else if ("extra_attributes".equalsIgnoreCase(fieldKey) && fieldValObj instanceof List) {
                                    List<?> attributes = (List<?>) fieldValObj;
                                    for (int k = 0; k < attributes.size() - 1; k += 2) {
                                        Object attrK = attributes.get(k);
                                        Object attrV = attributes.get(k + 1);
                                        if (attrK instanceof byte[] && attrV instanceof byte[]) {
                                            String valString = new String((byte[]) attrV);
                                            if (!valString.contains("?")) {
                                                formattedMatches.add("   ↳ " + new String((byte[]) attrK) + ": " + valString);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                formattedMatches.add("⚠️ [RADAR CLEAN] No matching threat profiles found.");
            }
        } catch (Exception e) {
            formattedMatches.add("❌ AI Search Error: " + e.getMessage());
        }

        return formattedMatches;
    }
    public ThreatEvaluationResult analyzeAndDecide(String attackDescription, AutomatedDefenseService defenseService) {
        float[] queryCoords = embeddingService.getEmbedding(attackDescription);
        byte[] queryVectorBytes = new byte[queryCoords.length * 4];
        ByteBuffer.wrap(queryVectorBytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().put(queryCoords);

        try {
            List<Object> rawResults = redisTemplate.execute((RedisCallback<List<Object>>) connection -> {
                RedisAsyncCommandsImpl<byte[], byte[]> commands =
                        (RedisAsyncCommandsImpl<byte[], byte[]>) connection.getNativeConnection();
                StatefulRedisConnection<byte[], byte[]> nativeConn = commands.getStatefulConnection();
                ArrayOutput<byte[], byte[]> output = new ArrayOutput<>(ByteArrayCodec.INSTANCE);

                CommandArgs<byte[], byte[]> args = new CommandArgs<>(ByteArrayCodec.INSTANCE)
                        .add("threat_index")
                        .add("(*)=>[KNN 1 @threat_vector $query_vector]")
                        .add("PARAMS").add("2").add("query_vector").add(queryVectorBytes)
                        .add("DIALECT").add("2");

                ProtocolKeyword searchCommand = new ProtocolKeyword() {
                    @Override public byte[] getBytes() { return "FT.SEARCH".getBytes(); }
                    @Override public String name() { return "FT.SEARCH"; }
                };

                nativeConn.sync().dispatch(searchCommand, output, args);
                return output.get();
            });

            double lowestScore = 1.0;
            String matchedAttack = "None";

            if (rawResults != null) {
                for (int i = 0; i < rawResults.size() - 1; i++) {
                    Object currentItem = rawResults.get(i);
                    Object nextItem = rawResults.get(i + 1);

                    // Safely check if current element is a byte array before casting
                    if (currentItem instanceof byte[]) {
                        String dictKey = new String((byte[]) currentItem);

                        if ("results".equalsIgnoreCase(dictKey) && nextItem instanceof List) {
                            List<?> resultsList = (List<?>) nextItem;
                            if (!resultsList.isEmpty() && resultsList.get(0) instanceof List) {
                                List<?> recordFields = (List<?>) resultsList.get(0);

                                for (int j = 0; j < recordFields.size() - 1; j++) {
                                    Object fieldKeyObj = recordFields.get(j);
                                    Object fieldValObj = recordFields.get(j + 1);

                                    if (fieldKeyObj instanceof byte[] && "extra_attributes".equalsIgnoreCase(new String((byte[]) fieldKeyObj)) && fieldValObj instanceof List) {
                                        List<?> attributes = (List<?>) fieldValObj;
                                        for (int k = 0; k < attributes.size() - 1; k += 2) {
                                            Object kObj = attributes.get(k);
                                            Object vObj = attributes.get(k + 1);
                                            if (kObj instanceof byte[] && vObj instanceof byte[]) {
                                                String attrKey = new String((byte[]) kObj);
                                                String attrVal = new String((byte[]) vObj);

                                                if ("__threat_vector_score".equals(attrKey)) {
                                                    lowestScore = Double.parseDouble(attrVal);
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

            return defenseService.evaluateThreatScore(lowestScore, matchedAttack);

        } catch (Exception e) {
            return new ThreatEvaluationResult(
                    ThreatEvaluationResult.DefenseAction.ALLOW_TRAFFIC,
                    1.0,
                    "Unknown",
                    "Error during evaluation: " + e.getMessage()
            );
        }
    }
}