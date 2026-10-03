package com.phishing.PhishingDetector;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.List;

@Controller
public class PhishingController {

    private final PhishingService phishingService;
    private final ScanHistoryRepository scanHistoryRepository;

    public PhishingController(
            PhishingService phishingService,
            ScanHistoryRepository scanHistoryRepository) {

        this.phishingService = phishingService;
        this.scanHistoryRepository = scanHistoryRepository;
    }

    @GetMapping("/")
    public String home(Model model) {

        addStatistics(model);

        return "index";
    }

    @PostMapping("/check")
    public String checkUrl(
            @RequestParam String url,
            Model model) {

        PhishingService.AnalysisResult result = phishingService.analyze(url);

        model.addAttribute("url", url);
        model.addAttribute("score", result.getScore());
        model.addAttribute("result", result.getRiskLevel());
        model.addAttribute("reasons", result.getReasons());

        addStatistics(model);

        return "index";
    }

    @GetMapping("/history")
    public String history(Model model) {

        List<ScanHistory> history = scanHistoryRepository.findAll();

        model.addAttribute("history", history);

        return "history";
    }

    @PostMapping("/history/clear")
    public String clearHistory() {

        scanHistoryRepository.deleteAll();

        return "redirect:/history";
    }

    private void addStatistics(Model model) {

        List<ScanHistory> history = scanHistoryRepository.findAll();

        long totalScans = history.size();

        long highRisk = history.stream()
                .filter(scan -> "High Risk".equals(scan.getRiskLevel()))
                .count();

        long suspicious = history.stream()
                .filter(scan -> "Suspicious".equals(scan.getRiskLevel()))
                .count();

        long lowRisk = history.stream()
                .filter(scan -> "Low Risk".equals(scan.getRiskLevel()))
                .count();

        model.addAttribute("totalScans", totalScans);
        model.addAttribute("highRisk", highRisk);
        model.addAttribute("suspicious", suspicious);
        model.addAttribute("lowRisk", lowRisk);
    }
}