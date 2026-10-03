package com.phishing.PhishingDetector;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Service
public class PhishingService {

    private final ScanHistoryRepository scanHistoryRepository;

    public PhishingService(ScanHistoryRepository scanHistoryRepository) {
        this.scanHistoryRepository = scanHistoryRepository;
    }

    public AnalysisResult analyze(String url) {

        List<String> reasons = new ArrayList<>();

        if (url == null || url.trim().isEmpty()) {
            return new AnalysisResult(
                    0,
                    0,
                    "Invalid URL",
                    List.of("URL cannot be empty."),
                    false);
        }

        url = url.trim();

        if (!url.startsWith("http://")
                && !url.startsWith("https://")) {

            return new AnalysisResult(
                    0,
                    0,
                    "Invalid URL",
                    List.of("URL must start with http:// or https://"),
                    false);
        }

        int score = 0;

        String lowerUrl = url.toLowerCase();

        URI uri;

        try {
            uri = new URI(url);

            if (uri.getHost() == null) {
                return new AnalysisResult(
                        0,
                        0,
                        "Invalid URL",
                        List.of("The URL does not contain a valid domain."),
                        false);
            }

        } catch (Exception e) {
            return new AnalysisResult(
                    0,
                    0,
                    "Invalid URL",
                    List.of("The URL format is invalid."),
                    false);
        }

        String host = uri.getHost().toLowerCase();

        // 1. HTTP check
        if (lowerUrl.startsWith("http://")) {
            score += 1;
            reasons.add("Website does not use HTTPS.");
        }

        // 2. @ symbol
        if (url.contains("@")) {
            score += 2;
            reasons.add("URL contains @ symbol.");
        }

        // 3. Long URL
        if (url.length() > 75) {
            score += 1;
            reasons.add("URL is unusually long.");
        }

        // 4. Suspicious keywords
        String[] suspiciousWords = {
                "login",
                "verify",
                "secure",
                "account",
                "update",
                "bank",
                "password",
                "signin",
                "confirm",
                "wallet",
                "payment"
        };

        for (String word : suspiciousWords) {
            if (lowerUrl.contains(word)) {
                score += 1;
                reasons.add("Suspicious keyword found: " + word);
            }
        }

        // 5. Many hyphens
        long hyphenCount = host.chars()
                .filter(ch -> ch == '-')
                .count();

        if (hyphenCount >= 3) {
            score += 1;
            reasons.add("Domain contains many hyphens.");
        }

        // 6. IP address
        if (isIpAddress(host)) {
            score += 2;
            reasons.add(
                    "URL uses an IP address instead of a domain name.");
        }

        // 7. Too many subdomains
        String[] domainParts = host.split("\\.");

        if (domainParts.length > 4) {
            score += 1;
            reasons.add("URL contains many subdomains.");
        }

        // 8. Suspicious TLD
        String[] suspiciousTlds = {
                ".xyz",
                ".top",
                ".click",
                ".work",
                ".support",
                ".zip"
        };

        for (String tld : suspiciousTlds) {
            if (host.endsWith(tld)) {
                score += 2;
                reasons.add(
                        "Potentially suspicious domain extension: " + tld);
                break;
            }
        }

        // 9. URL shortener
        String[] shorteners = {
                "bit.ly",
                "tinyurl.com",
                "t.co",
                "goo.gl",
                "ow.ly"
        };

        for (String shortener : shorteners) {
            if (host.equals(shortener)
                    || host.endsWith("." + shortener)) {

                score += 2;
                reasons.add("URL uses a shortening service.");
                break;
            }
        }

        String riskLevel;

        if (score >= 6) {
            riskLevel = "High Risk";
        } else if (score >= 3) {
            riskLevel = "Suspicious";
        } else {
            riskLevel = "Low Risk";
        }

        int riskPercentage = Math.min(score * 10, 100);

        ScanHistory history = new ScanHistory(url, score, riskLevel);

        scanHistoryRepository.save(history);

        return new AnalysisResult(
                score,
                riskPercentage,
                riskLevel,
                reasons,
                true);
    }

    private boolean isIpAddress(String host) {

        String ipRegex = "^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}"
                + "(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$";

        return Pattern.matches(ipRegex, host);
    }

    public static class AnalysisResult {

        private final int score;
        private final int riskPercentage;
        private final String riskLevel;
        private final List<String> reasons;
        private final boolean valid;

        public AnalysisResult(
                int score,
                int riskPercentage,
                String riskLevel,
                List<String> reasons,
                boolean valid) {

            this.score = score;
            this.riskPercentage = riskPercentage;
            this.riskLevel = riskLevel;
            this.reasons = reasons;
            this.valid = valid;
        }

        public int getScore() {
            return score;
        }

        public int getRiskPercentage() {
            return riskPercentage;
        }

        public String getRiskLevel() {
            return riskLevel;
        }

        public List<String> getReasons() {
            return reasons;
        }

        public boolean isValid() {
            return valid;
        }
    }
}