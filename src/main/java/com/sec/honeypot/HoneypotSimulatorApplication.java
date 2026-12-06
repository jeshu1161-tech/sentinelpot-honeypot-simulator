package com.sec.honeypot;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class HoneypotSimulatorApplication {

    public static void main(String[] args) {
        SpringApplication.run(HoneypotSimulatorApplication.class, args);
    }
}
