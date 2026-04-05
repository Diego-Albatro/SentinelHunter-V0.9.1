# SentinelHunter – Professional Product Roadmap

Version: 0.9 (Pre-Commercial Phase)
Author: Diego Albatro
Goal: Build a sellable, research-grade security scanning platform

---

# 🎯 Vision

SentinelHunter will evolve into:

🖥 A professional desktop security suite  
🧠 A research-grade offensive testing engine  
☁ A future SaaS-based scanning platform  

Primary goal: Create a stable, commercial-ready core engine before expanding UI and SaaS layers.

---

# 🏗 Development Phases

---

# 🔥 PHASE 1 — Engine Stabilization (Foundation)

Status: In Progress

Objective:
Harden the core scanning engine for reliability, accuracy, and commercial stability.

### Deliverables

- [ ] Create `ScanController` abstraction layer
- [ ] Unify scan API for GUI + CLI
- [ ] Add proper timeout manager
- [ ] Add request retry system
- [ ] Implement global rate limiter
- [ ] Implement thread pool controller
- [ ] Improve false-positive filtering
- [ ] Stabilize SSRF hardened logic
- [ ] Improve time-based SQL jitter calibration
- [ ] Harden context-aware XSS engine
- [ ] Add sink-aware XSS refinement
- [ ] Improve response fingerprint clustering

### Result

Engine becomes stable, modular, and interface-independent.

---

# 🔥 PHASE 2 — Unified Scan API

Objective:
Allow both CLI and GUI to use the same scanning backend.

### Deliverables

Create:

engine/scan_controller.py

Public API:

start_scan(target, mode)
get_status(scan_id)
get_results(scan_id)

- [ ] Add progress callback system
- [ ] Decouple GUI from core logic
- [ ] Refactor core/scanner.py into wrapper
- [ ] Add internal stage event hooks

### Result

One engine. Multiple interfaces.

---

# 🔥 PHASE 3 — Professional CLI Interface

Objective:
Make SentinelHunter usable by automation engineers and DevSecOps.

### Deliverables

Command structure:

sentinel scan https://target.com --mode deep
sentinel status <scan_id>
sentinel report <scan_id>
sentinel diff <scan1> <scan2>

- [ ] JSON output support
- [ ] Exit codes for CI/CD
- [ ] Config file support
- [ ] Quiet mode / verbose mode

### Result

Enterprise automation compatibility.

---

# 🔥 PHASE 4 — GUI Hardening

Objective:
Make GUI stable, thread-safe, and professional.

### Deliverables

- [ ] Replace direct thread UI updates with callback-safe mechanism
- [ ] Real progress tracking per stage
- [ ] Severity filters
- [ ] Sorting by risk score
- [ ] Export PDF report
- [ ] Dark-mode professional UI polish
- [ ] Scan statistics dashboard

### Result

Sellable desktop security suite.

---

# 🔥 PHASE 5 — Productization Layer

Objective:
Prepare for monetization.

### Deliverables

- [ ] Versioning system
- [ ] License key system
- [ ] Trial mode restrictions
- [ ] Feature gating
- [ ] Obfuscation / code protection
- [ ] Installer packaging (Windows/Linux)
- [ ] Logging & crash reporting

### Result

Commercial-grade product build.

---

# 🔥 PHASE 6 — Advanced Offensive Engine

Objective:
Move from scanner → research-grade tool.

### Deliverables

- [ ] Blind SSRF detection
- [ ] DNS-based exfil validation
- [ ] Advanced WAF bypass engine
- [ ] Payload mutation engine v2
- [ ] Behavioral anomaly detection
- [ ] Adaptive payload chaining
- [ ] ML-assisted response clustering

### Result

Competitive against mid-tier professional scanners.

---

# 🔥 PHASE 7 — SaaS Platform (Future Expansion)

Objective:
Cloud-hosted scanning platform.

### Deliverables

- [ ] FastAPI backend
- [ ] Job queue system
- [ ] Multi-tenant architecture
- [ ] Auth system
- [ ] Billing integration
- [ ] API key system
- [ ] Dashboard frontend (React or Vue)

### Result

Recurring revenue SaaS platform.

---

# 📊 Estimated Timeline (8–12 hours/day)

Phase 1: 10–14 days  
Phase 2: 5–7 days  
Phase 3: 5–7 days  
Phase 4: 10–15 days  
Phase 5: 7–10 days  
Phase 6: Ongoing research phase  
Phase 7: 30+ days expansion  

Total (commercial-ready desktop product):
~30–45 days

---

# 🛡 Core Design Principles

- No feature removal, only additive improvements
- Interface must not contain scanning logic
- Every finding must pass validation layer
- False positives must be minimized aggressively
- Deduplication must remain strict
- Risk scoring must stay consistent
- All scanning must be thread-safe

---

# 📌 Current Focus

Engine stabilization + ScanController abstraction.

## Progress Snapshot

- [x] Stable passive finding dedup / signal cleanup
- [x] Unsigned JWT cookie detection foundation
- [x] Request-context profile foundation for authenticated scanning
- [ ] Auth differential validation upgrade (response similarity / protected-content heuristics)

Next major milestone:
Sink-aware XSS refinement integrated into active_stage.

---

# 🚀 End Goal

SentinelHunter v1.0:

✔ Stable engine  
✔ Professional GUI  
✔ Full CLI  
✔ Exportable reports  
✔ Ready for paid distribution  
