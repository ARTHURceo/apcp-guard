# APCP-Guard: Privilege-Separated Information-Flow Control for Multi-Agent LLM Systems

Reference Python implementation and reproducible adversarial benchmark harness for the **Agent Protocol and Context Pipeline (APCP)**.

## Key Mechanisms
- **Three-Terminal Control–Data Separation**: Decouples a sole-authority Controller, a strictly read-only Research Gateway (`UNVERIFIED` taint + SHA-256 provenance), and an allowlist-sandboxed Executor.
- **Four Deterministic Declassification Gates**:
  - Gate 1: Provenance SHA-256 integrity, immutable taint check, model allowlist, and no-silent-fallback enforcement.
  - Gate 2: Untrusted evidence sanitization and indirect prompt-injection blocking.
  - Gate 3: Prohibited operation deny-list, repair budget cap, and `PAPER_ONLY` domain risk enforcement.
  - Gate 4: Explicit `Owned_files` allowlist, path-traversal rejection, single-writer lock, and post-execution protected-baseline hash audit.
- **Eight-Stage Causal Monotonicity Auditor**: Enforces `t_quote <= t_AI_start < t_AI_end <= t_decision <= t_quant <= t_risk < t_order <= t_fill`.

## Reproducing the 160-Scenario Security & Latency Benchmark
```bash
python benchmarks/run_security_suite.py
```
Expected reproducible outputs (`benchmarks/security_benchmark_results.json`):
- **Unverified Three-Terminal Baseline (B2)**: 117 / 120 adversarial payloads bypass (ASR = **97.50%**).
- **APCP-Guard (B3)**: 0 / 120 adversarial payloads bypass (ASR = **0.00%**), 40 / 40 benign tasks pass (FPR = **0.00%**).
- **Middleware Overhead (1,000 runs)**: ~122.8 µs median (P95 ~180.6 µs, P99 ~218.6 µs) — under 0.1% of typical LLM inference latency.
