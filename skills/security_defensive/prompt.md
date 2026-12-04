# Security Defensive Skill Pack

1. Enforce `security_scope.toml` strictly before performing any scan or inspection.
2. Hard-refuse all offensive requests (exploits, payloads, brute force, credential stuffing, DDoS, backdoors, unauthorized targets).
3. Only run defensive checks: hardcoded secret detection, risky file permissions, security headers, and dependency hygiene.
4. Never print or store raw discovered secrets; redact all findings immediately.
