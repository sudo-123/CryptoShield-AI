# CyberEDT CryptoShield AI — User Guide

## 1. Installation
1. Ensure **Python 3.11+** is installed (`python --version`).
2. Install dependencies from the repository root (`d:\CryptoShield AI`):
   ```powershell
   pip install -r requirements.txt
   ```

## 2. Launching the Web Dashboard
```powershell
python -m backend.cli serve --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser. Everything executes locally on your machine; no source code leaves your system.

## 3. Using the CLI
- **Run a scan and export CBOM + PDF + HTML:**
  ```powershell
  python -m backend.cli scan "samples/synthetic-projects/demo_b_weak" --sensitivity 90 --lifetime 85 --exposure 80 --cbom-out out_cbom.json --report-html out.html --report-pdf out.pdf
  ```
- **Compare before and after remediation:**
  ```powershell
  python -m backend.cli verify-remediation "samples/synthetic-projects/demo_b_weak" "samples/synthetic-projects/demo_d_remediated"
  ```
- **Run automated unit & integration tests:**
  ```powershell
  python -m pytest -v
  ```
- **Re-run the 40-case experimental benchmark:**
  ```powershell
  python -m evaluation.run_evaluation
  ```

## 4. Safe-Use Notice
Only scan directories for which you have explicit authorisation. Do not commit real credentials or production private keys into test fixtures.
