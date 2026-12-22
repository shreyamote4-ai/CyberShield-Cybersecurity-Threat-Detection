# CYBERSHIELD – URL SECURITY AUDITOR
## Cybersecurity Capstone Project Report

**Student Name:** __________________________  
**Course:** Honeywell Future Skills Edge – Cybersecurity  
**Project Type:** Defensive Cybersecurity / Web Application  
**Date:** __________________________

## 1. Abstract
CyberShield is a Python-based educational tool designed to help users recognize suspicious website links. Phishing links are commonly used to trick people into revealing passwords, banking details and other sensitive information. The application examines a submitted URL for warning signs such as insecure HTTP, unusually long addresses, URL shorteners, IP-based destinations, punycode and suspicious words. It also performs basic DNS and TLS certificate checks. The result is displayed as a simple risk score with an explanation of the detected indicators.

## 2. Problem Statement
Users often receive unknown links through email, text messages and social media. They may not recognize misleading URLs or understand why a link could be risky. A simple awareness tool can demonstrate common warning signs before a user decides whether to trust a link.

## 3. Objectives
- Understand common phishing and malicious-link indicators.
- Build a defensive URL-analysis application.
- Demonstrate basic DNS and HTTPS/TLS concepts.
- Present findings in a clear and understandable format.
- Encourage safe browsing and responsible cybersecurity practices.

## 4. Scope
The prototype performs lightweight checks on URLs supplied by the user. It does not exploit websites, bypass authentication, download files or perform unauthorized penetration testing. It is intended for learning and awareness.

## 5. Tools and Technologies
- Python 3 – application logic
- Flask – local web application framework
- HTML/CSS – user interface
- `urllib.parse` – URL parsing
- `socket` – DNS resolution
- `ssl` – TLS certificate verification
- `ipaddress` – IP address validation

## 6. System Workflow
1. User enters a website URL.
2. Application validates and parses the URL.
3. The application checks URL structure and suspicious indicators.
4. DNS resolution is attempted.
5. If HTTPS is used, a basic TLS certificate check is attempted.
6. A heuristic risk score is calculated.
7. Findings and limitations are displayed to the user.

## 7. Risk Scoring
The prototype adds points when it detects warning signs. The score is capped at 100.
- Low: 0–19
- Medium: 20–44
- High: 45–100

This score is only a learning aid. It is not a probability and must not be treated as proof that a site is malicious or safe.

## 8. Test Plan
| Test | Input / Condition | Expected Result |
|---|---|---|
| 1 | Valid HTTPS URL | URL is parsed and HTTPS note is displayed |
| 2 | HTTP URL | Insecure HTTP warning is displayed |
| 3 | URL with `@` | Destination-disguise warning is displayed |
| 4 | Known URL shortener | Hidden-destination warning is displayed |
| 5 | IP address as host | IP-based destination warning is displayed |
| 6 | Very long URL | Long-URL warning is displayed |
| 7 | Invalid URL | Validation error is displayed |
| 8 | HTTPS certificate/network failure | TLS check failure is reported without claiming the site is malicious |

## 9. Cybersecurity Concepts Demonstrated
- Phishing and social engineering awareness
- Digital attack vectors (malicious links)
- Domain names and DNS
- HTTPS and TLS certificates
- Basic threat indicators and risk reporting
- Defensive security and responsible testing

## 10. Limitations
The application uses simple heuristics. Attackers can create harmful links without triggering these checks, and legitimate sites can trigger warnings. The application does not query a commercial threat-intelligence database. Results depend on network availability.

## 11. Future Scope
- Add trusted threat-intelligence feeds.
- Add a downloadable scan report.
- Add safe scan-history storage.
- Add a larger test suite and automated testing.
- Improve detection using a curated, regularly updated dataset.

## 12. Conclusion
CyberShield demonstrates how basic cybersecurity concepts can be applied in a practical defensive application. It helps learners understand suspicious URL patterns, DNS and TLS checks, risk indicators and the importance of careful link handling. The project is suitable as a learning prototype and can be extended with additional defensive features.

## 13. References
- Honeywell Future Skills Edge Program: https://futureskillsedge.in/
- Python documentation: https://docs.python.org/3/
- Flask documentation: https://flask.palletsprojects.com/
- OWASP Phishing guidance and web security learning resources: https://owasp.org/
