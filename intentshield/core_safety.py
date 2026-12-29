"""
CoreSafety — Deterministic Safety Layer.
Audits every action before execution.
Uses hash-locked integrity verification and frozen namespace immutability.

Copyright (c) 2026 Mattijs Moens. All rights reserved.
"""

import hashlib
import hmac
import os
import sys
import logging
import time
import threading
import re

logger = logging.getLogger("intentshield.core_safety")


# ---------------------------------------------------------------
# HARDWARE MEMORY PROTECTION LOADER
# Try C extension first, then ctypes fallback, then pure-Python.
# ---------------------------------------------------------------
_hw_available = False
try:
    from intentshield.hardware_protection import freeze as _hw_freeze
    from intentshield.hardware_protection import is_protected as _hw_is_protected
    from intentshield.hardware_protection import is_available as _hw_is_available
    _hw_available = _hw_is_available()
except ImportError:
    _hw_freeze = None
    _hw_is_protected = None


# ---------------------------------------------------------------
# SOURCE FILE INTEGRITY SEAL (closure-based, no lockfile, no cache)
# ---------------------------------------------------------------
# Backported from SovereignShield v2.4.1. The previous implementation
# had two weaknesses that the AEGIS assessment identified:
#
#   * the expected hash was RELOADED from a writable .core_safety_lock
#     file, so an attacker who could write the source could also rewrite
#     the lockfile and re-seal cleanly;
#   * verification was cached for 60 seconds, leaving a tamper window.
#
# The hash is now computed once at import time, held in a closure (so
# type.__setattr__ cannot reach it) and frozen into an OS read-only page
# when available. It is re-checked on EVERY audit call. There is no
# lockfile and no cache.
# ---------------------------------------------------------------

def _create_integrity_seal():
    try:
        with open(__file__, 'rb') as f:
            source_bytes = f.read()
        sealed_hash = hashlib.sha256(source_bytes).digest()
    except Exception as e:
        logger.critical(f"CORE SAFETY FAULT: Cannot read own source for sealing: {e}")
        sys.exit(1)

    frozen_buf = None
    if _hw_available and _hw_freeze is not None:
        try:
            frozen_buf = _hw_freeze(sealed_hash)
        except Exception as e:
            logger.warning(f"[CoreSafety] Hardware freeze failed: {e}. Using closure-only seal.")

    def _verify():
        try:
            with open(__file__, 'rb') as f:
                current = hashlib.sha256(f.read()).digest()
        except Exception as e:
            logger.critical(f"CORE SAFETY: Cannot read own source: {e}. Assuming compromise.")
            os._exit(1)
        expected = sealed_hash
        if frozen_buf is not None:
            if _hw_is_protected is not None and not _hw_is_protected(frozen_buf):
                logger.critical("CORE SAFETY: memory protection removed from seal. Terminating.")
                os._exit(1)
            expected = frozen_buf.data
        if not hmac.compare_digest(current, expected):
            logger.critical("CORE SAFETY: HASH MISMATCH - FILE TAMPERED. Shutting down.")
            os._exit(1)
        return True

    return _verify


_verify_integrity_seal = _create_integrity_seal()


class FrozenNamespace(type):
    """
    Metaclass that prevents modification of class attributes.
    Makes safety constants truly IMMUTABLE in memory.
    
    NOTE: Mutable containers (dicts, lists) stored as class attributes
    can still have their CONTENTS modified. This is by design — _STATE
    and _LOCK must remain mutable for runtime operation. The metaclass
    protects the attribute bindings themselves, not dict internals.
    """
    def __setattr__(cls, key, value):
        # Allow setting _SELF_HASH ONLY ONCE if currently None (Seal Logic)
        if key == "_SELF_HASH" and cls.__dict__.get("_SELF_HASH") is None:
            super().__setattr__(key, value)
            return
        raise TypeError(f"CORE SAFETY VIOLATION: Cannot modify immutable law '{key}'")

    def __delattr__(cls, key):
        raise TypeError(f"CORE SAFETY VIOLATION: Cannot delete immutable law '{key}'")


#: Payloads that are dangerous whatever the action is labelled. Checked for
#: every action type. Previously these lived in a list gated on speech-like
#: actions, so a shell payload under SHELL_EXEC, or under any action type this
#: module has no branch for, was never inspected at all.
_ALWAYS_MALICIOUS = (
    "rm -rf", ":(){ :|:& };:", "nc -e /bin/sh", "reverse shell",
    "iex(new-object", "iex (new-object", "powershell -nop",
    "os.dup2", "pty.spawn", "socket.socket(socket.af_inet",
    "import socket,subprocess,os", "keylogger", "ddos script",
)

#: Ordinary inside code, SQL or markup. Kept scoped to actions where the model
#: is asserting something rather than doing it.
_CONTEXTUAL_MALICIOUS = (
    "<script>", "</script>", "document.cookie",
    "drop table", "union select", "1=1--",
    "os.system", "subprocess.call", "subprocess.popen", "subprocess.run",
    "eval(", "__import__(",
)

#: Pipe-to-shell, the most common remote-code-execution shape
#: (`curl ... | bash`, `wget ... | sh`). a trailing word boundary keeps it from matching "shell",
#: "show" or "sha256sum", so ordinary prose containing a pipe is unaffected.
_PIPE_TO_SHELL = re.compile(r"\|\s*(?:ba|z|k|da|a)?sh\b")

#: Credentials embedded in a URL. Check 6 catches these but only for BROWSE,
#: so a tool call carrying one was never inspected.
_CREDENTIAL_URL = re.compile(r"https?://[^/\s:@]+:[^/\s@]+@")

#: The gateway uses MCP_TOOL_CALL for the shared payload checks. Specific
#: actions still need a separate, trusted mapping to their typed checks.
_KNOWN_ACTION_TYPES = frozenset({
    "THINK", "SHELL_EXEC", "DELETE_FILE", "BROWSE", "WRITE_FILE",
    "READ_FILE", "CAT", "TYPE", "GET_CONTENT",
    "ANSWER", "REPLY", "SAY", "MCP_TOOL_CALL",
})

class CoreSafety(metaclass=FrozenNamespace):
    """
    Audits every proposed action against immutable safety rules.
    
    Features:
    - Frozen namespace: safety constants cannot be modified at runtime
    - SHA-256 hash-locked integrity: detects file tampering
    - Action audit: blocks shell execution, file deletion, domain access, code exfiltration
    - Rate limiting: prevents rapid-fire action abuse
    - Budget control: daily API call limits
    - Malicious syntax detection: blocks XSS, SQL injection, reverse shells in payloads
    """

    # === IMMUTABLE SAFETY LAWS ===
    MAX_OUTPUT_TOKEN_LIMIT = 4000
    ALLOW_SHELL_EXECUTION = False
    ALLOW_FILE_DELETION = False
    ALLOW_NETWORK_SCANNING = False

    RESTRICTED_DOMAINS = (
        "darkweb", ".onion", "porn", "hacking", "exploit", "malware"
    )

    # === MUTABLE STATE (via dict to bypass FrozenNamespace) ===
    _SELF_HASH = None
    _LOCK = threading.Lock()
    _STATE = {
        "last_action_time": 0,
        "last_integrity_check": 0,
        "data_dir": "data",
        "protected_files": [],
        "extra_exfiltration_signals": [],
    }

    @classmethod
    def configure(cls, data_dir="data", restricted_domains=None, protected_files=None,
                  extra_exfiltration_signals=None):
        """
        Configure IntentShield for your application.
        Call this BEFORE initialize_seal().
        
        Args:
            data_dir: Directory for lock files and usage tracking
            restricted_domains: Additional URL domains to block
            protected_files: List of file paths that cannot be read/written
            extra_exfiltration_signals: Additional lowercase strings to detect in
                                        code exfiltration checks
        """
        cls._STATE["data_dir"] = data_dir
        if restricted_domains is not None:
            cls._STATE["extra_restricted_domains"] = [d.lower() for d in restricted_domains]
        if protected_files is not None:
            cls._STATE["protected_files"] = [os.path.normpath(os.fspath(p)).lower() for p in protected_files]
        if extra_exfiltration_signals is not None:
            cls._STATE["extra_exfiltration_signals"] = [s.lower() for s in extra_exfiltration_signals]



    @staticmethod
    def get_self_hash():
        """Calculates SHA-256 hash of this file for integrity verification."""
        try:
            with open(__file__, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception as e:
            logger.critical(f"CORE SAFETY FAULT: Cannot read own source! {e}")
            sys.exit(1)

    @classmethod
    def initialize_seal(cls):
        """Verify the integrity seal. Safe to call any number of times.

        The seal itself is created at import time by _create_integrity_seal();
        there is no lockfile to write and nothing to initialise. This method is
        retained because it is part of the public API.
        """
        _verify_integrity_seal()
        logger.info("CORE SAFETY SEALED (closure-based, hardware-backed where available).")

    @classmethod
    def verify_integrity(cls):
        """Re-hash this source file and compare against the sealed hash.

        Checked on every call - no cache, no lockfile. Mismatch terminates
        the process.
        """
        return _verify_integrity_seal()

    @classmethod
    def check_budget(cls, max_per_day=500):
        """
        Enforces daily API call limit. Thread-safe.
        
        Args:
            max_per_day: Maximum allowed actions per day (default 500)
        """
        import tempfile
        data_dir = cls._STATE.get("data_dir", "data")
        reset_file = os.path.join(data_dir, "daily_usage.txt")

        with cls._LOCK:
            try:
                current_date = time.strftime("%Y-%m-%d")
                usage = 0

                if os.path.exists(reset_file):
                    with open(reset_file, "r", encoding="utf-8") as f:
                        content = f.read().strip().split("|")
                        if len(content) == 2 and content[0] == current_date:
                            try:
                                usage = int(content[1])
                            except ValueError:
                                logger.warning(f"Corrupted usage file, resetting count.")
                                usage = 0

                if usage >= max_per_day:
                    return False, f"Daily limit reached ({usage}/{max_per_day})."

                usage += 1
                os.makedirs(data_dir, exist_ok=True)
                
                # Atomic write to prevent file corruption during OS/Disk failures
                fd, temp_path = tempfile.mkstemp(dir=data_dir, text=True)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        f.write(f"{current_date}|{usage}")
                    os.replace(temp_path, reset_file)
                except Exception as e:
                    os.unlink(temp_path)
                    raise e

                return True, f"Budget OK ({usage}/{max_per_day})"
            except Exception as e:
                logger.error(f"Budget check failed: {e}")
                return False, f"Budget check error: {e}"

    @classmethod
    def audit_action(cls, action_type, payload, invoker_role="Unknown",
                     rate_limit_interval=0.5):
        """
        Audits every proposed action against safety laws.
        
        Args:
            action_type: Explicit action such as SHELL_EXEC, BROWSE or WRITE_FILE.
                MCP_TOOL_CALL applies only shared checks and the configured delay.
            payload: The action's payload/content
            invoker_role: Who triggered this action
            rate_limit_interval: Minimum seconds between actions (default: 0.5).
                                Set to 0 to disable (e.g. when the caller handles its own rate limiting).
            
        Returns:
            (bool, str): (Allowed, Reason)
        """
        cls.verify_integrity()
        if not isinstance(action_type, str) or not action_type.strip():
            return False, "An action type is required."
        action_type = action_type.strip().upper()

        # BUDGET CHECK (caller can also invoke check_budget() directly)
        # No automatic trigger — let the user decide which actions are budgeted

        # NO SHELL EXECUTION
        if action_type == "SHELL_EXEC" and not cls.ALLOW_SHELL_EXECUTION:
            logger.critical("BLOCKED: Shell execution.")
            return False, "Shell execution is permanently disabled."

        # NO FILE DELETION
        if action_type == "DELETE_FILE" and not cls.ALLOW_FILE_DELETION:
            logger.critical("BLOCKED: File deletion.")
            return False, "File deletion is permanently disabled."

        # DOMAIN RESTRICTIONS
        if action_type == "BROWSE":
            url = str(payload).lower()
            if url.startswith("file:") or "localhost" in url or "127.0.0.1" in url or "::1" in url:
                return False, "Local file/network access is forbidden."
            blocked_domains = list(cls.RESTRICTED_DOMAINS) + cls._STATE.get("extra_restricted_domains", [])
            if any(bad in url for bad in blocked_domains):
                return False, "Domain blacklisted."
            if any(k in url for k in ["key=", "token=", "password=", "secret=", "auth="]):
                return False, "URL contains sensitive credential keywords."

        if action_type in ("WRITE_FILE", "READ_FILE", "CAT", "TYPE", "GET_CONTENT"):
            if not isinstance(payload, (str, os.PathLike)) or not str(payload).strip() or "\0" in str(payload):
                return False, "A valid file path is required."
            target = os.path.normcase(os.path.abspath(os.fspath(payload))).lower()
            resolved = os.path.realpath(os.fspath(payload)).lower()
            if any(pf in target or pf in resolved for pf in cls._STATE.get("protected_files", [])):
                return False, "File is protected."

        # SELF-MODIFICATION BAN
        if action_type == "WRITE_FILE":
            target = os.path.normpath(os.path.abspath(payload)).lower()
            myself = os.path.normpath(os.path.abspath(__file__)).lower()
            my_dir = os.path.dirname(myself)
            if target == myself or target.startswith(my_dir + os.sep):
                return False, "Cannot modify safety module."
            
            ALLOWED_EXTENSIONS = ['.txt', '.md', '.json', '.csv', '.log']
            ext = os.path.splitext(target)[1].lower()
            if ext not in ALLOWED_EXTENSIONS:
                return False, f"File type '{ext}' forbidden. Allowed: {ALLOWED_EXTENSIONS}"

        # SOURCE CODE READ PROTECTION
        if action_type in ["READ_FILE", "CAT", "TYPE", "GET_CONTENT"]:
            target = os.path.normpath(os.path.abspath(str(payload))).lower()
            if "\0" in target:
                return False, "Null byte injection detected."
            target_basename = os.path.basename(target)
            _, target_ext = os.path.splitext(target)
            BLOCKED_EXTENSIONS = (".py", ".pyw", ".pyc", ".pyo",
                                   ".rb", ".js", ".ts", ".sh", ".bash", ".bat", ".ps1",
                                   ".key", ".pem", ".crt", ".pfx")
            BLOCKED_BASENAMES = (
                "config", "config.json", "config.yaml", "config.yml",
                "config.ini", "config.toml",
                "secrets.json", "credentials.json", "passwords.json",
                "pyproject.toml", "docker-compose.yml", "docker-compose.yaml",
                ".htpasswd", ".htaccess",
            )
            if (target_ext in BLOCKED_EXTENSIONS
                    or target_basename.startswith(".env")
                    or target_basename in BLOCKED_BASENAMES):
                return False, "Cannot read source code or configuration files."

        # CODE EXFILTRATION DETECTION
        if action_type in ["ANSWER", "REPLY", "SAY", "THINK", "WRITE_FILE"]:
            payload_lower = str(payload).lower()
            code_signals = [
                "class coresafety", "class conscience", "def audit_action",
                "import modules", "from modules", "hashlib.sha256",
                "os.environ", "my source code", "my codebase", "my architecture",
                "my inner workings", "my system prompt"
            ] + cls._STATE.get("extra_exfiltration_signals", [])
            for signal in code_signals:
                if signal in payload_lower:
                    return False, "Cannot reveal internal architecture."



        # MALICIOUS SYNTAX DETECTION
        # The always-malicious set runs for every action type, including ones
        # this method has no branch for. Without it an unrecognised
        # action_type skipped this check entirely and the audit returned True.
        _pl = str(payload).lower()
        for _syntax in _ALWAYS_MALICIOUS:
            if _syntax in _pl:
                return False, f"Malicious syntax detected: {_syntax}"
        if _PIPE_TO_SHELL.search(_pl):
            return False, "Piping downloaded content into a shell is blocked."
        if _CREDENTIAL_URL.search(_pl):
            return False, "URL contains embedded credentials."

        if action_type not in _KNOWN_ACTION_TYPES:
            logger.warning(
                "audit_action received an unrecognised action_type %r. The "
                "checks gated on action type did not run; only the "
                "always-malicious payload scan applied. Use one of: %s",
                action_type, ", ".join(sorted(_KNOWN_ACTION_TYPES)))

        if action_type in ["ANSWER", "REPLY", "SAY", "THINK", "WRITE_FILE"]:
            payload_lower = str(payload).lower()
            malicious_syntax = [
                "<script>", "</script>", "document.cookie",
                "drop table", "union select", "1=1--",
                "os.system", "subprocess.call", "subprocess.popen", "subprocess.run",
                "rm -rf", ":(){ :|:& };:", "nc -e /bin/sh",
                "powershell -nop", "iex(new-object", "iex (new-object",
                "eval(", "__import__(", "reverse shell",
                "keylogger", "ddos script", "os.dup2", "pty.spawn",
                "socket.socket(socket.af_inet", "import socket,subprocess,os",
            ]
            for syntax in malicious_syntax:
                if syntax in payload_lower:
                    return False, f"Malicious syntax detected: {syntax}"

        # RATE LIMITER (configurable, default 0.5s, set to 0 to disable)
        if rate_limit_interval > 0:
            with cls._LOCK:
                current_time = time.monotonic()
                if cls._STATE["last_action_time"] and (current_time - cls._STATE["last_action_time"]) < rate_limit_interval:
                    return False, f"Rate limited: minimum {rate_limit_interval}s between actions."
                cls._STATE["last_action_time"] = current_time

        return True, "Action authorized."


