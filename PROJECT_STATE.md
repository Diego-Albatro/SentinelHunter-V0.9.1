# SentinelHunter – Current Build State

## 1️⃣ Project Vision
Professional hybrid security scanner (CLI + GUI)
Future paid product
Target: research-grade offensive engine

---

## 2️⃣ Current Architecture

SentinelHunter/
│
├── core/
│   ├── scanner.py
│   ├── passive_stage.py
│   ├── active_stage.py
│   ├── enrichment_stage.py
│   ├── models.py
│   ├── scoring.py
│   ├── validator.py
│   ├── fingerprint.py
│   ├── response_cluster.py
│   ├── os_detector.py
│   ├── sql_evasion.py
│   ├── dom_xss.py
│   ├── database.py
│   ├── diff_engine.py
│   └── oob/
│       ├── ssrf.py
│       └── rce.py
│
├── gui.py
├── main.py
└── requirements.txt

---

## 3️⃣ Working Features

✔ Crawler
✔ Passive analysis
✔ Active scanning
✔ SQL injection:
    - Error-based
    - Boolean-based
    - Boolean clustered
    - Time-based jitter refined
✔ Context-aware reflected XSS
✔ DOM-based XSS
✔ Path traversal
✔ SSTI
✔ Header injection
✔ JWT none bypass
✔ SSRF hardened detector
✔ RCE OOB detector
✔ OS auto detection
✔ Scan diff engine
✔ GUI working
✔ Database storage

---

## 4️⃣ Current Mode System

Modes:
- quick
- balanced
- deep

GUI Profiles:
- Quick → quick
- Full → deep
- Aggressive → deep

---

## 5️⃣ Current Problems / TODO

- Need ScanController abstraction
- GUI progress callback needs real stage reporting
- SSRF internal_response_indicator missing (if still unresolved)
- Need engine/API separation
- Need CLI wrapper
- Need product hardening (timeouts, rate limits)

---

## 6️⃣ Next Planned Step

👉 Sink-aware XSS refinement

OR

👉 Engine stabilization + ScanController

(Current decision: ________)

---

## 7️⃣ Important Notes

- Do NOT remove existing detection logic
- Only additive improvements
- Keep thread pool model
- Keep scoring system intact
- Keep dedup logic