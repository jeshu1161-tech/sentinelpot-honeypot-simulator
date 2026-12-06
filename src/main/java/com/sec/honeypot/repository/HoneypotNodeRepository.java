package com.sec.honeypot.repository;

import com.sec.honeypot.model.HoneypotNode;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface HoneypotNodeRepository extends JpaRepository<HoneypotNode, Long> {
    Optional<HoneypotNode> findByNodeCode(String nodeCode);
}
