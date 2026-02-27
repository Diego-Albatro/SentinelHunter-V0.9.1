# SentinelHunter v2 — Current State

## Architecture
- StageEngine
- PassiveStage
- ActiveStage
- EnrichmentStage
- ScopeController
- Crawler
- ResultStore

## ActiveStage Capabilities
- Path Traversal (depth-based)
- SQL Injection
  - Error-based
  - Boolean-based (ratio threshold)
  - Time-based (3+3 jitter refined, deep mode)
- Context-aware Reflected XSS
- SSTI detection
- Header Injection (strict)
- JWT none-alg detection + bypass
- Fingerprint deduplication
- Threaded param scanning

## Modes
- quick
- balanced
- deep

## Current Phase
Optimization & refinement phase