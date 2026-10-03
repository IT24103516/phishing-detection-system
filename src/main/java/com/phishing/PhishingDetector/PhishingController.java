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
    public String home() {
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
}