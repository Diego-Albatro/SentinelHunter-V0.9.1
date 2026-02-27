# SentinelHunter – System Architecture

---

# 🧠 Core Principle

One Engine
Multiple Interfaces

GUI and CLI must NEVER contain scanning logic.

---

# 📦 Architecture Layers

---

## 1️⃣ Core Layer

Location: core/

Contains:
- Passive stage
- Active stage
- Enrichment stage
- Detection engines
- Scoring system
- Validation system
- Fingerprinting
- Response clustering

Responsibility:
Actual vulnerability detection.

---

## 2️⃣ Engine Layer

Location: engine/

Contains:
- ScanController
- Thread manager
- Timeout manager
- Retry system
- Rate limiter
- Progress dispatcher

Responsibility:
Scan orchestration and lifecycle control.

---

## 3️⃣ Interface Layer

Location: interfaces/

CLI:
- Command parsing
- Output formatting

GUI:
- Tkinter or Qt
- Progress display
- Results visualization

Responsibility:
User interaction only.

---

## 4️⃣ Storage Layer

Location: core/database.py

Responsibilities:
- Store scans
- Retrieve scans
- Scan diff
- History tracking

---

# 🔄 Scan Flow

User → Interface → ScanController → Stages → Findings → Validation → Storage → Interface Display

---

# 🛡 Detection Flow

1. Baseline request
2. Passive analysis
3. Active injection
4. Response comparison
5. Fingerprint clustering
6. Validation
7. Risk scoring
8. Deduplication
9. Storage

---

# 🧩 Module Isolation Rule

Every detector must:
- Return Finding objects only
- Never modify global state
- Never update UI
- Never print to console

---

# 🔮 Future Expansion

- ML anomaly detection layer
- Behavioral analysis engine
- Distributed scan engine
- SaaS multi-tenant architecture
