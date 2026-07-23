package com.chaosshield.engine.config;

import com.chaosshield.engine.service.ThreatVectorService;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DataSeeder {

    @Bean
    CommandLineRunner initDatabase(ThreatVectorService vectorService) {
        return args -> {
            System.out.println("🌱 [SEEDER] Inserting test AI threat vectors...");

            vectorService.convertAndSaveThreat("101", "Unauthorized SQL injection attempt on user login");
            vectorService.convertAndSaveThreat("102", "Exfiltrating sensitive customer database files via HTTP");
            vectorService.convertAndSaveThreat("103", "Brute force password cracking on admin SSH port");

            System.out.println("✅ [SEEDER] Test threats seeded successfully!");
        };
    }
}