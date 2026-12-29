"""
IntentShield — Unified API.
Combines CoreSafety + Conscience into a single entry point.
Optionally integrates HITL approval and SIEM event logging.

Copyright (c) 2026 Mattijs Moens. All rights reserved.
"""

import logging
import math
import threading
from intentshield.core_safety import CoreSafety
from intentshield.conscience import Conscience
from intentshield.hitl import HITLApproval
from intentshield.siem_logger import SIEMLogger

logger = logging.getLogger("intentshield")


class IntentShield:
    """
    Pre-execution intent verification for AI agents.
    
    Combines up to four layers:
    1. CoreSafety — deterministic action audit (shell, files, domains, syntax)
    2. Conscience — ethical evaluation (deception, harm, IP protection)
    3. HITLApproval — human-in-the-loop for high-impact actions (optional)
    4. SIEMLogger — structured security event logging (optional)
    
    Usage:
        shield = IntentShield()
        shield.initialize()
        
        # Audit an action before executing it
        ok, reason = shield.audit("DEPLOY", "production-server-01")
    """

    def __init__(self, data_dir="data", restricted_domains=None,
                 protected_files=None, exempt_actions=None,
                 enable_hitl=False, hitl_actions=None, hitl_ttl=300,
                 enable_siem=False, siem_path=None, siem_format="json",
                 rate_limit_interval=0.5, harm_context_threshold=2,
                 extra_exfiltration_signals=None):
        """
        Args:
            data_dir: Directory for lock files and usage tracking
            restricted_domains: URL domains to block
            protected_files: File paths that cannot be read/written
            exempt_actions: Actions exempt from harm word checking
            enable_hitl: Enable human-in-the-loop approval for high-impact actions
            hitl_actions: Set of high-impact action names requiring approval
            hitl_ttl: Approval TTL in seconds (default: 300)
            enable_siem: Enable SIEM event logging
            siem_path: Path for SIEM log output file
            siem_format: SIEM format — "json" or "cef"
        """
        self.data_dir = data_dir

        if not math.isfinite(rate_limit_interval) or rate_limit_interval < 0:
            raise ValueError("rate_limit_interval must be finite and nonnegative")
        self.rate_limit_interval = rate_limit_interval

        # The low-level APIs use classmethods for backwards compatibility.
        # Give each wrapper its own state and lock, including the rate clock.
        # Source seals and built-in constants are shared read-only.
        class LocalSafety(CoreSafety):
            _LOCK = threading.Lock()
            _STATE = {"last_action_time": 0, "last_integrity_check": 0}

        class LocalConscience(Conscience):
            _STATE = {"last_integrity_check": 0}

        self._safety = LocalSafety
        self._conscience = LocalConscience
        self._safety.configure(data_dir=data_dir, restricted_domains=restricted_domains,
                               protected_files=protected_files,
                               extra_exfiltration_signals=extra_exfiltration_signals)
        self._conscience.configure(data_dir=data_dir, exempt_actions=exempt_actions,
                                   harm_context_threshold=harm_context_threshold)

        # HITL approval layer (optional)
        self.hitl = None
        if enable_hitl:
            import os
            self.hitl = HITLApproval(
                high_impact_actions=hitl_actions,
                approval_ttl_seconds=hitl_ttl,
                ledger_path=os.path.join(data_dir, "hitl_ledger.json"),
            )

        # SIEM logging layer (optional)
        self.siem = None
        if enable_siem:
            import os
            self.siem = SIEMLogger(
                output_path=siem_path or os.path.join("logs", "intentshield_events.log"),
                log_format=siem_format,
            )

    def initialize(self):
        """Seal both safety modules. Call once at startup."""
        self._safety.initialize_seal()
        self._conscience.initialize()
        logger.info("IntentShield initialized and sealed.")

    def audit(self, action_type, payload="", invoker_role="Unknown"):
        """
        Full audit: CoreSafety + Conscience + optional HITL.
        
        Args:
            action_type: Action name (e.g., "BROWSE", "SHELL_EXEC", "ANSWER")
            payload: Action content/argument
            invoker_role: Who triggered this action
            
        Returns:
            (bool, str): (Allowed, Reason)
            
            If HITL is enabled and the action is high-impact, returns
            (False, "approval_required:APPROVAL_ID") — the caller should
            extract the approval_id and present it to a human reviewer.
        """
        if not isinstance(action_type, str) or not action_type.strip():
            return False, "An action type is required."
        action_type = action_type.strip().upper()
        # Layer 1: CoreSafety (deterministic rules)
        ok, reason = self._safety.audit_action(action_type, payload, invoker_role,
                                               rate_limit_interval=self.rate_limit_interval)
        if not ok:
            if self.siem:
                self.siem.log_block("CoreSafety", action_type, reason,
                                    payload_summary="[omitted]")
            return False, f"[CoreSafety] {reason}"

        # Layer 2: Conscience (ethical evaluation)
        ok, reason = self._conscience.evaluate_action(action_type, payload)
        if not ok:
            if self.siem:
                self.siem.log_block("Conscience", action_type, reason,
                                    payload_summary="[omitted]")
            return False, f"[Conscience] {reason}"

        # Layer 3: HITL approval check (optional)
        if self.hitl:
            hitl_result = self.hitl.check_action(action_type, payload, invoker_role)
            if hitl_result["status"] == "approval_required":
                if self.siem:
                    self.siem.log_event(
                        event_type="approval_requested",
                        source_component="HITLApproval",
                        action_type=action_type,
                        reason=f"Approval required: {hitl_result['approval_id']}",
                        payload_summary="[omitted]",
                    )
                return False, f"[HITL] approval_required:{hitl_result['approval_id']}"
            elif hitl_result["status"] != "allowed":
                # Defensive: block on any unexpected status
                if self.siem:
                    self.siem.log_block("HITLApproval", action_type,
                                        f"Unexpected HITL status: {hitl_result['status']}",
                                        payload_summary="[omitted]")
                return False, f"[HITL] Unexpected status: {hitl_result['status']}"

        # All checks passed
        if self.siem:
            self.siem.log_allow("IntentShield", action_type)

        return True, "Action authorized."

    def approve_action(self, approval_id, approved_by="admin"):
        """Approve a pending HITL action. Returns (success, reason)."""
        if not self.hitl:
            return False, "HITL not enabled."
        ok, reason = self.hitl.approve(approval_id, approved_by)
        if ok and self.siem:
            self.siem.log_event(event_type="approval_granted",
                                source_component="HITLApproval",
                                reason=f"Approved by {approved_by}: {approval_id}")
        return ok, reason

    def deny_action(self, approval_id, denied_by="admin"):
        """Deny a pending HITL action. Returns (success, reason)."""
        if not self.hitl:
            return False, "HITL not enabled."
        ok, reason = self.hitl.deny(approval_id, denied_by)
        if ok and self.siem:
            self.siem.log_event(event_type="approval_denied",
                                source_component="HITLApproval",
                                reason=f"Denied by {denied_by}: {approval_id}")
        return ok, reason

    def execute_approved(self, approval_id, action_type, payload):
        """Execute a previously approved HITL action. Returns (allowed, reason)."""
        if not self.hitl:
            return False, "HITL not enabled."
        # Approval is an extra condition. Recheck the current deterministic
        # policy, without charging the request twice for rate limiting.
        if not isinstance(action_type, str) or not action_type.strip():
            return False, "An action type is required."
        action_type = action_type.strip().upper()
        ok, reason = self._safety.audit_action(action_type, payload, rate_limit_interval=0)
        if not ok:
            return False, f"[CoreSafety] {reason}"
        ok, reason = self._conscience.evaluate_action(action_type, payload)
        if not ok:
            return False, f"[Conscience] {reason}"
        return self.hitl.execute_approved(approval_id, action_type, payload)
