package com.sec.honeypot.analyzer;

import com.sec.honeypot.model.AdversaryProfile;
import com.sec.honeypot.model.AttackEvent;
import com.sec.honeypot.model.ServiceType;
import com.sec.honeypot.model.Severity;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Analyzes raw simulated honeypot events to extract IOCs, map MITRE ATT&CK techniques,
 * and compute a deterministic 0-100 risk score and severity level.
 */
@Component
public class ThreatAnalyzer {

    public void analyze(AttackEvent event) {
        String payload = event.getPayload() == null ? "" : event.getPayload();
        String lower = payload.toLowerCase(Locale.ROOT);
        List<String> indicators = new ArrayList<>();
        indicators.add("ip:" + event.getSourceIp());

        int score = 20;

        // 1. Classify MITRE ATT&CK technique & category based on payload and service
        if (lower.contains("${jndi:") || lower.contains("union select") || lower.contains("or 1=1")
                || lower.contains("<script") || lower.contains("sleep(")) {
            event.setMitreTactic("Initial Access");
            event.setMitreTechniqueId("T1190");
            event.setMitreTechniqueName("Exploit Public-Facing Application");
            if (lower.contains("${jndi:")) {
                event.setAttackCategory("Log4j JNDI Injection");
                indicators.add("sig:jndi-lookup");
                score += 55;
            } else if (lower.contains("union select") || lower.contains("or 1=1") || lower.contains("sleep(")) {
                event.setAttackCategory("SQL Injection");
                indicators.add("sig:sqli");
                score += 45;
            } else {
                event.setAttackCategory("XSS Probe");
                indicators.add("sig:xss");
                score += 30;
            }
        } else if (lower.contains("../") || lower.contains("/etc/passwd") || lower.contains("win.ini")) {
            event.setMitreTactic("Discovery");
            event.setMitreTechniqueId("T1083");
            event.setMitreTechniqueName("File and Directory Discovery");
            event.setAttackCategory("Path Traversal / LFI");
            indicators.add("sig:path-traversal");
            score += 40;
        } else if (lower.contains("wget ") || lower.contains("curl ") || lower.contains("chmod +x")
                || lower.contains("/bin/sh") || lower.contains("bash -i") || lower.contains("powershell")) {
            event.setMitreTactic("Execution");
            event.setMitreTechniqueId("T1059");
            event.setMitreTechniqueName("Command and Scripting Interpreter");
            event.setAttackCategory("Remote Payload Execution");
            indicators.add("sig:shell-dropper");
            score += 55;
        } else if (lower.contains("whoami") || lower.contains("uname -a") || lower.contains("id;")
                || lower.contains("net user") || lower.contains("systeminfo")) {
            event.setMitreTactic("Discovery");
            event.setMitreTechniqueId("T1082");
            event.setMitreTechniqueName("System Information Discovery");
            event.setAttackCategory("Post-Exploit Recon");
            indicators.add("sig:sys-recon");
            score += 35;
        } else if (lower.contains("smb") || lower.contains("ipc$") || lower.contains("eternalblue")
                || event.getServiceType() == ServiceType.SMB) {
            event.setMitreTactic("Lateral Movement");
            event.setMitreTechniqueId("T1021");
            event.setMitreTechniqueName("Remote Services");
            event.setAttackCategory("SMB Lateral Probe");
            indicators.add("sig:smb-probe");
            score += 42;
        } else if (lower.contains("user:") || lower.contains("pass:") || lower.contains("login")
                || lower.contains("root/") || lower.contains("admin/")) {
            event.setMitreTactic("Credential Access");
            event.setMitreTechniqueId("T1110");
            event.setMitreTechniqueName("Brute Force");
            event.setAttackCategory("Credential Brute Force");
            indicators.add("sig:brute-force");
            score += 28;
        } else {
            event.setMitreTactic("Discovery");
            event.setMitreTechniqueId("T1046");
            event.setMitreTechniqueName("Network Service Discovery");
            if (event.getAttackCategory() == null || event.getAttackCategory().isBlank()) {
                event.setAttackCategory("Port / Banner Scan");
            }
            indicators.add("sig:service-scan");
            score += 12;
        }

        // 2. Adversary profile modifier
        if (event.getAdversaryProfile() == AdversaryProfile.APT_INTRUDER) {
            score += 18;
        } else if (event.getAdversaryProfile() == AdversaryProfile.WEB_EXPLOITER) {
            score += 10;
        } else if (event.getAdversaryProfile() == AdversaryProfile.MANUAL_CUSTOM) {
            score += 8;
        } else {
            score += 4;
        }

        // 3. Clamp score & assign severity
        int finalScore = Math.max(5, Math.min(100, score));
        event.setRiskScore(finalScore);
        event.setSeverity(Severity.fromScore(finalScore));

        // 4. Add payload hash IOC
        indicators.add("sha256:" + shortSha256(payload));
        event.setIocs(String.join(", ", indicators));
    }

    private String shortSha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 6; i++) {
                sb.append(String.format("%02x", digest[i]));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return "unavailable";
        }
    }
}
