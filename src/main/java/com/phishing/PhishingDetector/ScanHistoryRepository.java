package com.phishing.PhishingDetector;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ScanHistoryRepository
        extends JpaRepository<ScanHistory, Long> {

    List<ScanHistory> findTop5ByOrderByScannedAtDesc();

    List<ScanHistory> findAllByOrderByScannedAtDesc();

    boolean existsByUrl(String url);
}