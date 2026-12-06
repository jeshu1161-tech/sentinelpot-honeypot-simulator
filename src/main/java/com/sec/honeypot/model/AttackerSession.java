package com.sec.honeypot.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "attacker_sessions")
public class AttackerSession {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String sourceIp;

    private String countryCode;
    private String asn;

    @Enumerated(EnumType.STRING)
    private AdversaryProfile primaryProfile;

    private Instant firstSeen;
    private Instant lastSeen;
    private long eventCount;
    private int maxRiskScore;
    private double avgRiskScore;

    @Enumerated(EnumType.STRING)
    private Severity highestSeverity;

    @Column(length = 1000)
    private String observedTechniques;

    public Long getId() { return id; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }
    public String getAsn() { return asn; }
    public void setAsn(String asn) { this.asn = asn; }
    public AdversaryProfile getPrimaryProfile() { return primaryProfile; }
    public void setPrimaryProfile(AdversaryProfile primaryProfile) { this.primaryProfile = primaryProfile; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
    public long getEventCount() { return eventCount; }
    public void setEventCount(long eventCount) { this.eventCount = eventCount; }
    public int getMaxRiskScore() { return maxRiskScore; }
    public void setMaxRiskScore(int maxRiskScore) { this.maxRiskScore = maxRiskScore; }
    public double getAvgRiskScore() { return avgRiskScore; }
    public void setAvgRiskScore(double avgRiskScore) { this.avgRiskScore = avgRiskScore; }
    public Severity getHighestSeverity() { return highestSeverity; }
    public void setHighestSeverity(Severity highestSeverity) { this.highestSeverity = highestSeverity; }
    public String getObservedTechniques() { return observedTechniques; }
    public void setObservedTechniques(String observedTechniques) { this.observedTechniques = observedTechniques; }
}
