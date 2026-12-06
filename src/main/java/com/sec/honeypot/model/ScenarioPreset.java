package com.sec.honeypot.model;

public enum ScenarioPreset {
    MIXED_NOISE("Mixed Background Noise"),
    CREDENTIAL_STUFFING("Credential Stuffing Wave"),
    WEB_EXPLOITATION("Web Exploitation Surge"),
    APT_RECON("APT Recon & Lateral Movement");

    private final String label;

    ScenarioPreset(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }
}
