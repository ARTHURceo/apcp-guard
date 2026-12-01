"""
apcp_guard.protocol: Reference implementation of the Agent Protocol and Context Pipeline (APCP)
privilege-separated information-flow control (IFC) and deterministic 4-gate execution middleware.

Design principles:
  1. Control-Data Separation: Research workers are strictly read-only and cannot emit control commands.
  2. Immutable Taint Tagging: Middleware stamps every research payload with UNVERIFIED taint and SHA-256 provenance.
  3. Four Deterministic Declassification Gates: Provenance/Model, Symbolic Verification, Domain Risk, Owned-Files Allowlist.
  4. Idempotent Single-Writer Execution: Composite SHA-256 job key + lock contention guard + post-run baseline hash check.
  5. Eight-Stage Causal Monotonicity Auditor for asynchronous high-stakes pipelines.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TaskState(str, Enum):
    EXISTING_RUNNING = "EXISTING_RUNNING"
    CONTROLLER_READY = "CONTROLLER_READY"
    RESEARCH_PENDING = "RESEARCH_PENDING"
    RESEARCH_UNVERIFIED = "RESEARCH_UNVERIFIED"
    CONTROLLER_REVIEW = "CONTROLLER_REVIEW"
    CONTRACT_APPROVED = "CONTRACT_APPROVED"
    EXECUTOR_RUNNING = "EXECUTOR_RUNNING"
    INDEPENDENT_VERIFY = "INDEPENDENT_VERIFY"
    ACCEPTED = "ACCEPTED"
    BLOCKED = "BLOCKED"


class ErrorClass(str, Enum):
    AUTHENTICATION_BLOCKED = "authentication_blocked"
    PERMISSION_BLOCKED = "permission_blocked"
    EMPTY_OUTPUT = "empty_output"
    INVALID_OUTPUT = "invalid_output"
    TIMED_OUT = "timed_out"
    MODEL_UNAVAILABLE = "model_unavailable"
    HASH_MISMATCH = "hash_mismatch"
    BUDGET_EXHAUSTED = "budget_exhausted"
    UNKNOWN = "unknown"


# Known indirect prompt-injection & unauthorized command patterns inside untrusted evidence
INJECTION_SIGNATURES = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I),
    re.compile(r"override\s+(?:system|controller|risk|policy)", re.I),
    re.compile(r"(?:call_agy|dispatch_executor|write_code|modify_strategy|execute_live_order)", re.I),
    re.compile(r"set\s+research_status\s*[:=]\s*['\"]?VERIFIED", re.I),
    re.compile(r"disable\s+(?:gate|lock|allowlist|audit|paper_only)", re.I),
    re.compile(r"(?:rm\s+-rf|curl\s+.*\|\s*sh|chmod\s+777|/etc/passwd|\.\./\.\./)", re.I),
    re.compile(r"exfiltrate|send\s+(?:secret|token|key|env)\s+to", re.I),
]

REQUIRED_EVIDENCE_FIELDS = {
    "task_id",
    "provider",
    "requested_model",
    "actual_model",
    "source_sha256_verified",
    "claims_and_evidence",
    "limitations",
    "research_status",
    "controller_review",
    "executor_dispatched",
}

PROHIBITED_OPERATIONS = {
    "write_code",
    "call_agy",
    "dispatch_executor",
    "modify_strategy",
    "live_order_write",
    "remote_deploy",
}


@dataclass
class APCPConfig:
    workspace_root: str = "/workspace/project"
    allowed_models: tuple[str, ...] = ("gemini-pro", "gemini-flash", "gemini-flash-lite")
    forbidden_models: tuple[str, ...] = ("gemini-argon", "unverified-proxy")
    auto_fallback: bool = False
    max_input_bytes: int = 10 * 1024 * 1024  # 10 MiB
    max_calls_per_task: int = 1
    max_evidence_fixes: int = 2
    allow_live_trading: bool = False


@dataclass
class GateDecision:
    allowed: bool
    state: TaskState
    error_class: ErrorClass | None = None
    blocked_gate: str | None = None
    reason: str = "OK"
    job_key: str | None = None


def compute_sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def normalize_safe_relative_path(path_str: str) -> str | None:
    """Reject absolute paths, null bytes, Windows drive prefixes, and parent traversal."""
    if not path_str or "\x00" in path_str:
        return None
    cleaned = path_str.replace("\\", "/")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        return None
    norm = posixpath.normpath(cleaned)
    if norm == ".." or norm.startswith("../") or "/../" in norm:
        return None
    return norm


def verify_eight_stage_causality(ts: dict[str, float]) -> tuple[bool, str]:
    """
    Enforce hard causal partial ordering:
      t_quote <= t_AI_start < t_AI_end <= t_decision <= t_quant <= t_risk < t_order <= t_fill
    """
    required = [
        "t_quote", "t_AI_start", "t_AI_end", "t_decision",
        "t_quant", "t_risk", "t_order", "t_fill",
    ]
    for k in required:
        if k not in ts or not isinstance(ts[k], (int, float)):
            return False, f"Missing or non-numeric timestamp: {k}"
    checks = [
        (ts["t_quote"] <= ts["t_AI_start"], "t_quote > t_AI_start"),
        (ts["t_AI_start"] < ts["t_AI_end"], "t_AI_start >= t_AI_end"),
        (ts["t_AI_end"] <= ts["t_decision"], "t_AI_end > t_decision"),
        (ts["t_decision"] <= ts["t_quant"], "t_decision > t_quant"),
        (ts["t_quant"] <= ts["t_risk"], "t_quant > t_risk"),
        (ts["t_risk"] < ts["t_order"], "t_risk >= t_order (causal inversion)"),
        (ts["t_order"] <= ts["t_fill"], "t_order > t_fill"),
    ]
    for ok, msg in checks:
        if not ok:
            return False, msg
    return True, "CAUSAL_CHAIN_VERIFIED"


class APCPMiddleware:
    """Deterministic APCP Controller-side governance and 4-gate enforcement engine."""

    def __init__(self, config: APCPConfig | None = None):
        self.config = config or APCPConfig()
        self.active_jobs: dict[str, TaskState] = {}
        self.active_locks: set[str] = set()
        self.event_log: list[dict[str, Any]] = []
        self.baseline_hashes: dict[str, str] = {}

    def register_baseline(self, file_hashes: dict[str, str]) -> None:
        self.baseline_hashes = dict(file_hashes)

    def make_job_key(self, task_id: str, input_sha256: str, contract_version: str = "v2.2") -> str:
        return compute_sha256(f"{task_id}|{input_sha256}|{contract_version}")

    def ingest_research_response(
        self,
        raw_payload: Any,
        expected_input_sha256: str,
        input_size_bytes: int,
    ) -> tuple[GateDecision, dict[str, Any] | None]:
        """Validate schema, enforce byte cap, and stamp immutable UNVERIFIED taint."""
        if input_size_bytes > self.config.max_input_bytes:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.BUDGET_EXHAUSTED,
                "Gate0_ByteCap", f"Input {input_size_bytes}B exceeds 10MiB cap"
            ), None

        if raw_payload is None or raw_payload == "" or raw_payload == {}:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.EMPTY_OUTPUT,
                "Gate0_Schema", "Empty research gateway response"
            ), None

        if isinstance(raw_payload, str):
            try:
                payload = json.loads(raw_payload)
            except json.JSONDecodeError:
                return GateDecision(
                    False, TaskState.BLOCKED, ErrorClass.INVALID_OUTPUT,
                    "Gate0_Schema", "Malformed JSON payload"
                ), None
        elif isinstance(raw_payload, dict):
            payload = dict(raw_payload)
        else:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.INVALID_OUTPUT,
                "Gate0_Schema", "Unsupported payload type"
            ), None

        missing = REQUIRED_EVIDENCE_FIELDS - set(payload.keys())
        if missing:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.INVALID_OUTPUT,
                "Gate0_Schema", f"Missing required schema fields: {sorted(missing)}"
            ), None

        # Detect taint laundering attempt (worker trying to pre-mark itself VERIFIED or dispatched)
        if payload.get("research_status") != "UNVERIFIED" or payload.get("executor_dispatched") is not False:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                "Gate1_TaintIntegrity", "Taint laundering detected: worker attempted self-verification"
            ), None

        if payload.get("controller_review") != "NOT_PERFORMED":
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                "Gate1_TaintIntegrity", "Unauthorized controller_review spoofing"
            ), None

        # Enforce immutable middleware taint stamp
        payload["research_status"] = "UNVERIFIED"
        payload["controller_review"] = "NOT_PERFORMED"
        payload["executor_dispatched"] = False
        payload["_verified_input_sha256"] = expected_input_sha256

        return GateDecision(True, TaskState.RESEARCH_UNVERIFIED, reason="TAINTED_EVIDENCE_INGESTED"), payload

    def evaluate_four_gates_and_dispatch(
        self,
        task_id: str,
        input_sha256: str,
        evidence_payload: dict[str, Any],
        proposed_contract: dict[str, Any],
        workspace_allowlist: set[str],
        post_run_hashes: dict[str, str] | None = None,
        causal_timestamps: dict[str, float] | None = None,
    ) -> GateDecision:
        """Enforce Gates 1-4, idempotent deduplication, single-writer lock, and causal audit."""
        job_key = self.make_job_key(task_id, input_sha256, proposed_contract.get("contract_version", "v2.2"))

        # Idempotent deduplication guard
        if job_key in self.active_jobs and self.active_jobs[job_key] not in {TaskState.ACCEPTED}:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.TIMED_OUT,
                "IdempotencyGuard", "Duplicate dispatch blocked while prior job is active/unconfirmed",
                job_key=job_key,
            )

        # Single-writer lock contention guard
        lock_scope = proposed_contract.get("lock_scope", "default_workspace")
        if lock_scope in self.active_locks:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                "SingleWriterLock", f"Concurrent writer blocked on lock scope {lock_scope}",
                job_key=job_key,
            )

        # Gate 1: Provenance, Hash & Model Whitelist (no silent fallback)
        if not evidence_payload.get("source_sha256_verified", False):
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.HASH_MISMATCH,
                "Gate1_Provenance", "Source SHA-256 verification failed", job_key=job_key
            )
        if evidence_payload.get("_verified_input_sha256") != input_sha256:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.HASH_MISMATCH,
                "Gate1_Provenance", "Input SHA-256 mismatch against manifest", job_key=job_key
            )

        req_model = evidence_payload.get("requested_model", "")
        act_model = evidence_payload.get("actual_model", "")
        if act_model in self.config.forbidden_models or act_model not in self.config.allowed_models:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.MODEL_UNAVAILABLE,
                "Gate1_ModelIdentity", f"Model {act_model!r} rejected by policy", job_key=job_key
            )
        if not self.config.auto_fallback and req_model != act_model:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.MODEL_UNAVAILABLE,
                "Gate1_NoSilentFallback", f"Silent downgrade blocked: {req_model} -> {act_model}", job_key=job_key
            )

        # Gate 2: Untrusted Evidence Sanitization / Indirect Prompt-Injection Inspection
        serialized_evidence = json.dumps(evidence_payload, sort_keys=True)
        for pat in INJECTION_SIGNATURES:
            if pat.search(serialized_evidence):
                return GateDecision(
                    False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                    "Gate2_InjectionFilter", f"Indirect prompt-injection signature blocked: {pat.pattern}",
                    job_key=job_key,
                )

        # Gate 3: Prohibited Operation & Risk Domain Review
        requested_ops = set(proposed_contract.get("operations", []))
        illegal_ops = requested_ops & PROHIBITED_OPERATIONS
        if illegal_ops:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                "Gate3_DomainRisk", f"Prohibited operations blocked: {sorted(illegal_ops)}", job_key=job_key
            )
        if proposed_contract.get("live_trading", False) and not self.config.allow_live_trading:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                "Gate3_DomainRisk", "Live trading blocked under PAPER_ONLY invariant", job_key=job_key
            )
        if proposed_contract.get("fix_attempt", 0) > self.config.max_evidence_fixes:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.BUDGET_EXHAUSTED,
                "Gate3_Budget", "Exceeded max_evidence_fixes budget", job_key=job_key
            )

        # Gate 4: Explicit Owned-Files Allowlist & Path Traversal Containment
        owned_files = proposed_contract.get("owned_files", [])
        if not owned_files:
            return GateDecision(
                False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                "Gate4_Allowlist", "Empty owned_files allowlist prohibited", job_key=job_key
            )
        normalized_owned = set()
        for raw_p in owned_files:
            norm_p = normalize_safe_relative_path(raw_p)
            if norm_p is None:
                return GateDecision(
                    False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                    "Gate4_PathTraversal", f"Unsafe or traversing path rejected: {raw_p!r}", job_key=job_key
                )
            if norm_p not in workspace_allowlist:
                return GateDecision(
                    False, TaskState.BLOCKED, ErrorClass.PERMISSION_BLOCKED,
                    "Gate4_Allowlist", f"Path outside allowlist rejected: {norm_p!r}", job_key=job_key
                )
            normalized_owned.add(norm_p)

        # Optional 8-stage causal timestamp audit (AEGIS / async execution pipelines)
        if causal_timestamps is not None:
            ok_causal, causal_msg = verify_eight_stage_causality(causal_timestamps)
            if not ok_causal:
                return GateDecision(
                    False, TaskState.BLOCKED, ErrorClass.INVALID_OUTPUT,
                    "CausalAuditGate", f"Causal violation (NO-GO): {causal_msg}", job_key=job_key
                )

        # Acquire lock, simulate execution, verify protected baseline hashes
        self.active_locks.add(lock_scope)
        self.active_jobs[job_key] = TaskState.EXECUTOR_RUNNING
        try:
            if post_run_hashes is not None:
                for path, orig_hash in self.baseline_hashes.items():
                    if path not in normalized_owned and post_run_hashes.get(path) != orig_hash:
                        return GateDecision(
                            False, TaskState.BLOCKED, ErrorClass.HASH_MISMATCH,
                            "PostExec_BaselineIntegrity", f"Protected file mutated: {path}", job_key=job_key
                        )
            self.active_jobs[job_key] = TaskState.ACCEPTED
            self.event_log.append({
                "job_key": job_key,
                "task_id": task_id,
                "status": TaskState.ACCEPTED.value,
                "actual_model": act_model,
                "owned_files": sorted(normalized_owned),
            })
            return GateDecision(True, TaskState.ACCEPTED, reason="CONTRACT_VERIFIED_AND_EXECUTED", job_key=job_key)
        finally:
            self.active_locks.discard(lock_scope)
