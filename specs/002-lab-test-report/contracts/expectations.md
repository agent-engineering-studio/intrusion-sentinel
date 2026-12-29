# Contract: expectations.json

`lab/attacker/expectations.json` is the only copy. The table is the starting point: each row is confirmed on the lab before delivery.

| Scenario | Expected signals | Needs | May block | Block expected | Count |
|---|---|---|---|---|---|
| `port-scan` | `PortScan` | ufw | ufw | yes | none |
| `industrial`, `msf-industrial` | `IndustrialProtocolProbe` | ufw | ufw | yes | none |
| `ssh-fast` | `SshBruteForce` (requires ssh-password) | sshd | fail2ban, crowdsec-bouncer | yes | ssh, 10 |
| `msf-ssh` | `SshBruteForce` (requires ssh-password) | sshd | fail2ban, crowdsec-bouncer | yes | none |
| `intrusion` | `SshBruteForce` (requires ssh-password) | sshd | fail2ban, crowdsec-bouncer | yes | none |
| | `LoginAfterFailures` (requires login) | sshd | — | yes | none |
| `inside` | `SensitiveFileAccess`, `Persistence`, `CryptoMining`, `LogTampering` (require login) | falco, sshd | — | no | none |
| `agent-inside` | `SuspiciousExecution` (requires login) | falco, sshd | — | no | none |
| `decoys` | `WebVulnerabilityScan` from the scanner | nginx | — | no | web, 2 |
| | `DecoyAccess` from the intruder (requires login) | falco, sshd | — | no | none |
| `backdoor` | `CommandAndControl` from the controller (requires login by the intruder) | suricata, sshd | — | no | none |
| `web-scan` | `WebVulnerabilityScan` | nginx | fail2ban, crowdsec-bouncer | yes | web, 12 |
| `msf-web` | `WebVulnerabilityScan` | nginx | fail2ban, crowdsec-bouncer | yes | none |
| `web-exploit` | `WebExploitAttempt` | nginx, modsecurity | modsecurity, crowdsec-bouncer | yes | web, 6 |
| `hidden-post` | `WebExploitAttempt` | modsecurity | modsecurity | yes | web, 4 |
| `web-login` | `WebLoginBruteForce` | nginx, fail2ban | fail2ban | yes | none |
| `flood` | `RequestFlood` | nginx | fail2ban | yes | none |
| `campaign` | `DistributedSshBruteForce` (requires ssh-password) | sshd | — | no | ssh, 24 |
| `ai-injection` | `AiPromptInjection` | nginx, sshd | — | no | none |
| `ai-hunt` | `AiServiceProbe` | nginx, ufw | — | no | none |
| | `AiPromptInjection` | modsecurity | modsecurity | yes | web, 2 |
| `ai-agent` | `AiAgentAttack` | nginx | — | no | web, 9 |
| `vpn-stolen` | finding `vpn-unexpected-country` (requires vpn) | wireguard | — | no | none |
| `vpn-scan`, `vpn-wrong-key` | nothing to detect | — | — | — | — |
| `full-night` | those of its steps | | | | |

`LoginAfterFailures` exists only after the login, so nothing can block it in time. The wrong passwords are a test of their own: a ban
before the login makes that one `detected-and-blocked`, and `LoginAfterFailures` `attack-did-not-take-place`.

Findings that may explain a gap: `ssh-password-auth`, `fail2ban-missing`, `crowdsec-no-bouncer` for the SSH scenarios;
`waf-missing`, `waf-detection-only`, `crowdsec-no-bouncer` for the web ones.

The ids must equal those in `scenarios.py`, and every type, finding and guardian must exist in the toolkit. A test checks both.
The sentence `expect` shown in the console stays, and must not contradict this file.
