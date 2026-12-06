package com.sec.honeypot.model;

public enum AdversaryProfile {
    BOTNET_SCANNER("Automated Botnet / Scanner"),
    WEB_EXPLOITER("Web Application Exploiter"),
    APT_INTRUDER("Targeted Intruder (APT)"),
    MANUAL_CUSTOM("Manual / Custom Injection");

    private final String displayName;

    AdversaryProfile(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
