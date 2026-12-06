package com.sec.honeypot.service;

import com.sec.honeypot.model.AttackEvent;
import com.sec.honeypot.model.AttackerSession;
import com.sec.honeypot.model.Severity;
import com.sec.honeypot.repository.AttackEventRepository;
import com.sec.honeypot.repository.AttackerSessionRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

@Service
public class ReportExportService {

    private final AttackEventRepository eventRepository;
    private final AttackerSessionRepository sessionRepository;

    public ReportExportService(AttackEventRepository eventRepository, AttackerSessionRepository sessionRepository) {
        this.eventRepository = eventRepository;
        this.sessionRepository = sessionRepository;
    }

    public String generateMarkdownCaseStudy() {
        long total = eventRepository.count();
        long critical = eventRepository.countBySeverity(Severity.CRITICAL);
        long high = eventRepository.countBySeverity(Severity.HIGH);
        Double avgRisk = eventRepository.findAverageRiskScore();
        List<AttackerSession> topAttackers = sessionRepository.findAllByOrderByMaxRiskScoreDescEventCountDesc(PageRequest.of(0, 10));
        List<AttackEvent> recent = eventRepository.findAllByOrderByTimestampDesc(PageRequest.of(0, 15));

        StringBuilder md = new StringBuilder();
        md.append("# Honeypot Threat Analysis & Incident Case Study Report\n\n");
        md.append("- **Generated At**: ").append(Instant.now()).append("\n");
        md.append("- **Total Captured Events**: ").append(total).append("\n");
        md.append("- **Critical / High Alerts**: ").append(critical).append(" Critical / ").append(high).append(" High\n");
        md.append("- **Average Risk Score**: ").append(avgRisk == null ? 0.0 : Math.round(avgRisk * 10.0) / 10.0).append(" / 100\n\n");

        md.append("## 1. Top Threat Actors (Session Correlation)\n\n");
        md.append("| Source IP | Country | Profile | Events | Max Risk | Highest Severity | MITRE Techniques |\n");
        md.append("| :--- | :--- | :--- | ---: | ---: | :--- | :--- |\n");
        for (AttackerSession s : topAttackers) {
            md.append("| `").append(s.getSourceIp()).append("` | ")
              .append(s.getCountryCode()).append(" | ")
              .append(s.getPrimaryProfile()).append(" | ")
              .append(s.getEventCount()).append(" | ")
              .append(s.getMaxRiskScore()).append(" | ")
              .append(s.getHighestSeverity()).append(" | ")
              .append(s.getObservedTechniques()).append(" |\n");
        }

        md.append("\n## 2. Recent High-Interest Attack Telemetry\n\n");
        md.append("| Timestamp | Source IP | Node | Category | MITRE | Score | Payload |\n");
        md.append("| :--- | :--- | :--- | :--- | :--- | ---: | :--- |\n");
        for (AttackEvent e : recent) {
            String safePayload = e.getPayload() == null ? "" : e.getPayload().replace("|", "\\|").replace("\n", " ");
            md.append("| ").append(e.getTimestamp()).append(" | `")
              .append(e.getSourceIp()).append("` | ")
              .append(e.getNodeCode()).append(" | ")
              .append(e.getAttackCategory()).append(" | ")
              .append(e.getMitreTechniqueId()).append(" | ")
              .append(e.getRiskScore()).append(" | `")
              .append(safePayload).append("` |\n");
        }
        return md.toString();
    }

    public String generateCsvExport() {
        List<AttackEvent> events = eventRepository.findAllByOrderByTimestampDesc(PageRequest.of(0, 500));
        StringBuilder csv = new StringBuilder();
        csv.append("id,timestamp,sourceIp,country,nodeCode,service,port,profile,category,mitreId,mitreTactic,riskScore,severity,payload\n");
        for (AttackEvent e : events) {
            csv.append(e.getId()).append(',')
               .append(e.getTimestamp()).append(',')
               .append(escapeCsv(e.getSourceIp())).append(',')
               .append(escapeCsv(e.getCountryCode())).append(',')
               .append(escapeCsv(e.getNodeCode())).append(',')
               .append(e.getServiceType()).append(',')
               .append(e.getTargetPort()).append(',')
               .append(e.getAdversaryProfile()).append(',')
               .append(escapeCsv(e.getAttackCategory())).append(',')
               .append(escapeCsv(e.getMitreTechniqueId())).append(',')
               .append(escapeCsv(e.getMitreTactic())).append(',')
               .append(e.getRiskScore()).append(',')
               .append(e.getSeverity()).append(',')
               .append(escapeCsv(e.getPayload())).append('\n');
        }
        return csv.toString();
    }

    private String escapeCsv(String val) {
        if (val == null) return "\"\"";
        return "\"" + val.replace("\"", "\"\"") + "\"";
    }
}
