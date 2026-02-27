# SentinelHunter – Release Plan

Product: SentinelHunter
Target Version: v1.0 Commercial Desktop Edition
Release Strategy: Iterative + Feature Locked Milestones

---

# 🎯 Release Philosophy

- No unstable features in production builds
- All detections must pass validation layer
- False positive rate must remain controlled
- Performance must be predictable
- GUI must never freeze or crash

---

# 🏗 Version Milestones

---

## 🟢 v0.9 – Internal Stabilization Build

Audience: Developer only

Features:
- Full engine working
- All detection modules active
- ScanController abstraction
- Thread-safe execution
- Logging system
- Progress callback support

Goals:
- Remove major crashes
- Fix SSRF hardened bug
- Stabilize time-based SQL detection
- Refactor GUI to use controller

Status: Current Phase

---

## 🟡 v0.95 – Beta Desktop Build

Audience: Limited testers

Features:
- CLI fully operational
- GUI stable
- Exportable PDF reports
- Scan diff working
- Rate limiting
- Timeout system
- Retry logic
- Severity filters in GUI

Goals:
- Gather real scan feedback
- Measure performance on large targets
- Measure false positive rate

---

## 🔵 v1.0 – Commercial Desktop Edition

Audience: Paid users

Features:
- Professional installer
- License key validation
- Trial mode
- Feature gating (advanced modules locked)
- Versioning system
- Signed binaries
- Crash reporting

Goal:
Release stable, monetizable product.

---

# 📦 Packaging Strategy

Windows:
- PyInstaller build
- MSI installer

Linux:
- AppImage

Future:
- Docker engine build

---

# 📊 Performance Benchmarks Required Before v1.0

- Scan time under 5 min for medium target
- No memory leaks
- Thread pool stable
- CPU utilization controlled
- No GUI freeze

---

# 🚀 Release Model

Major version: Breaking architecture changes
Minor version: Feature additions
Patch version: Bug fixes

Example:
1.0.0
1.0.1
1.1.0
2.0.0
