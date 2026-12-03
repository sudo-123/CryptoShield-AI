# Deliverable D12: Live Demonstration Script & Viva Q&A Bank

## 1. Sample Opening Statement (Section 10.3)
> “Good morning. My OJT project at CyberEDT is CryptoShield AI, an AI-assisted cryptographic security assessment and post-quantum readiness platform. The project addresses a practical challenge: organisations cannot plan a secure cryptographic transition if they do not know where cryptography is used, what depends on it, and which systems need attention first. My prototype focuses on evidence-backed discovery, structured inventory, transparent risk prioritisation, and standards-grounded migration guidance.”

---

## 2. 10-Step Live Demonstration Sequence (Section 10.2)
Start the local dashboard before presenting:
```powershell
python -m backend.cli serve --host 127.0.0.1 --port 8000
```

1. **Show Read-Only Boundary:** Point out the `LOCAL SCAN • READ ONLY` badge and the defensive assessment banner in `http://127.0.0.1:8000`.
2. **Select Demo A (`demo_a_conventional`):** Choose it from the *Quick Sample Repository* dropdown with context `D=80, L=85, E=70`.
3. **Run Scan & Inspect Evidence:** Click **Run Read-Only Scan**; highlight the KPIs (`Weak Configs: 0`, `Quantum-Vulnerable: >= 4`) and show exact `file:line`, API, and snippet evidence.
4. **Explain RSA-2048 Without Overclaiming:** Open an `RSA-2048` finding (`RULE-RSA-001`) and explain that it is *not* cracked today, but requires long-term PQC planning under NIST IR 8547.
5. **Contrast with Demo B (`demo_b_weak`):** Scan `demo_b_weak` and show `RSA-1024`, `DES`, `AES-ECB`, `SHA-1`, `TLSv1`, and the redacted synthetic secret (`[REDACTED_SECRET]`) in a separate **Conventional Weaknesses** / **Secret Hygiene** category.
6. **Export CycloneDX CBOM:** Click **CBOM (CycloneDX 1.6)** tab and **Download CBOM JSON**, highlighting `cryptoProperties` and explicit `cryptoshield:*` conformance notes.
7. **Demonstrate Context-Aware Risk Model:** Uncheck *Supply Context (D/L/E)* and re-scan to prove the system outputs `Unknown / Insufficient evidence` rather than inventing scores; then compare `D=95, L=95, E=90` vs `D=10, L=10, E=15`.
8. **Inspect AI Grounded Explanation:** Show an AI explanation citing exact Finding ID (`F-001`) and Reference IDs (`NIST-FIPS-203`, `NIST-IR-8547`) while neutralizing the prompt-injection comment in `demo_b_weak`.
9. **Generate Reports & Verify Remediation:** Click **Download PDF Report** and run the **Before / After Remediation Verification** (`demo_b_weak` → `demo_d_remediated`) showing weaknesses dropping to 0 and PQC detections increasing.
10. **Show Honest Evaluation & Limitation:** Open the **Research Evaluation** tab (and `TC-37` `"sha" + "1"`) to explain the 1 honest false negative (`RULE-UNVERIFIED-001`) and why a clean scan does not prove security.

---

## 3. Viva Examination Questions & Model Answers
| Examiner Question | Concise, High-Scoring Answer |
|---|---|
| **Does CryptoShield crack RSA-2048?** | No. It is a defensive static inventory and assessment tool; no mainstream AI model cracks RSA-2048. |
| **Why is RSA quantum-vulnerable?** | A future fault-tolerant quantum computer running Shor's algorithm could solve integer factorisation efficiently. |
| **Does ML-KEM replace AES?** | No. ML-KEM (FIPS 203) establishes a shared secret; symmetric encryption like AES-256-GCM still encrypts bulk data. |
| **Why use AI if rules already detect algorithms?** | AI explains and organises deterministic evidence grounded in NIST/OWASP references; it never alters findings or decides mathematical security. |
| **How do you stop prompt injection in scanned files?** | Scanned files are never executed, deterministic AST/syntax rules ignore comments, and `guardrails.py` sanitizes injection directives and enforces citation/claim checks. |
| **What is CBOM and how conformant is yours?** | A Cryptography Bill of Materials (CycloneDX 1.6 / ECMA-424). Our JSON follows CycloneDX `cryptoProperties` and explicitly documents `cryptoshield:*` custom fields. |
| **Can a clean scan prove an app is secure?** | No. Coverage is bounded by supported Python/JS/config patterns, static visibility, and scan scope. |
| **What is your research contribution?** | The evaluated layered workflow comparing AST/syntax vs. regex (`100%` vs `78.6%` precision), transparent 5-dimension context scoring, and guardrail-enforced AI explanations. |
