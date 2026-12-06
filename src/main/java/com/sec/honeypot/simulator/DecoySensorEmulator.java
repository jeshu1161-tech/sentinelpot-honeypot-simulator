package com.sec.honeypot.simulator;

import com.sec.honeypot.model.ServiceType;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * Generates safe, realistic decoy responses for each simulated honeypot service.
 * Never executes OS commands or touches external networks.
 */
@Component
public class DecoySensorEmulator {

    public String emulateResponse(ServiceType serviceType, String payload) {
        String lower = payload == null ? "" : payload.toLowerCase(Locale.ROOT);
        return switch (serviceType) {
            case SSH -> {
                if (lower.contains("whoami")) yield "uid=0(root) gid=0(root) groups=0(root) [SANDBOX]";
                if (lower.contains("uname")) yield "Linux decoy-srv-01 5.15.0-91-generic x86_64 GNU/Linux [SANDBOX]";
                if (lower.contains("wget") || lower.contains("curl")) yield "HTTP/1.1 200 OK - Payload quarantined in virtual sinkhole";
                yield "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6 | Permission denied (publickey,password).";
            }
            case HTTP -> {
                if (lower.contains("union select") || lower.contains("or 1=1")) {
                    yield "HTTP/1.1 500 Internal Server Error (Simulated SQL syntax trap)";
                }
                if (lower.contains("../") || lower.contains("/etc/passwd")) {
                    yield "HTTP/1.1 200 OK | root:x:0:0:decoy:/root:/bin/false [SYNTHETIC]";
                }
                if (lower.contains("${jndi:")) {
                    yield "HTTP/1.1 400 Bad Request | JNDI lookup intercepted by decoy sinkhole";
                }
                yield "HTTP/1.1 401 Unauthorized | WWW-Authenticate: Basic realm=\"Admin Portal\"";
            }
            case SMB -> "SMB2 Negotiate Response: Dialect 0x0311 | STATUS_ACCESS_DENIED (Decoy Share)";
            case MYSQL -> "MySQL 8.0.36 | ERROR 1045 (28000): Access denied for user (Decoy DB)";
        };
    }
}
