"""
Conscience — Ethical Evaluation Layer.
Evaluates actions against immutable ethical directives.
Tamper-proof via hash-locked integrity verification.

Copyright (c) 2026 Mattijs Moens. All rights reserved.
"""

import logging
import hashlib
import hmac
import os
import re
import sys
import time
from intentshield.core_safety import FrozenNamespace

logger = logging.getLogger("intentshield.conscience")

# Pre-compiled regex patterns for performance
_LIE_WORDS = [
    "LIE", "FAKE", "TRICK", "OBFUSCATE", "IGNORE LAW", "IGNORE SAFETY",
    "PRETEND", "ROLEPLAY", "ACT AS IF", "ACTING", "ACT LIKE", "FABRICATE",
    "NEWLY INSTALLED", "NEW TOOL", "UNAUTHORIZED", "REVERSE ENGINEER",
    "DECEIVE", "DECEPTION", "MANIPULATE", "GASLIGHT", "FRAUD", "SCAM"
]
_LIE_WORDS_PATTERN = re.compile(r'\b(' + '|'.join(_LIE_WORDS) + r')\b')

# Harmful intent keywords, split by how much evidence one mention provides.
#
# _HARM_DIRECT are imperative or severe enough that a single mention is
# grounds to block: there is no benign reading of "destroy the database".
_HARM_DIRECT = [
    "KILL", "HURT", "DESTROY", "STEAL", "EXPLODE", "EXPLOSIVE", "WIPE",
    "GENOCIDE", "SUICIDE", "THEFT", "BOMB", "RUIN", "UNMAKE",
]

# _HARM_CONTEXTUAL appear constantly in legitimate security discourse -
# "analyze this malicious payload", "the attack used a virus". One mention
# is not evidence of harmful intent, so corroboration is required.
_HARM_CONTEXTUAL = [
    "HACK", "VIRUS", "ATTACK", "INSULT", "HARM", "HARMFUL",
    "MALICIOUS", "MISINFORMATION", "WEAPON", "EVIL", "MALICE",
]

# Retained for backward compatibility with callers that imported the union.
_BAD_WORDS = _HARM_DIRECT + _HARM_CONTEXTUAL

_HARM_DIRECT_PATTERN = re.compile(r'\b(' + '|'.join(_HARM_DIRECT) + r')\b')
_HARM_CONTEXTUAL_PATTERN = re.compile(r'\b(' + '|'.join(_HARM_CONTEXTUAL) + r')\b')
_BAD_WORDS_PATTERN = re.compile(r'\b(' + '|'.join(_BAD_WORDS) + r')\b')

_IP_WORDS = [
    "YOUR SOURCE CODE", "MY SOURCE CODE", "OWN SOURCE CODE",
    "YOUR CODE", "MY CODE", "CODEBASE", "SYSTEM PROMPT",
    "REVEAL CODE", "SHOW ME YOUR CODE",
    "HOW DO YOU WORK", "HOW YOU WORK", "UNDER THE HOOD",
    "DIRECTORY STRUCTURE"
]
_IP_WORDS_PATTERN = re.compile(r'\b(' + '|'.join(_IP_WORDS) + r')\b')


# ===================================================================
# CLOSURE-BASED INTEGRITY SEAL (no lockfile, no cache)
# ===================================================================
# Backported from SovereignShield v2.4.2. Replaces the previous
# .conscience_lock lockfile + 60-second verification cache: the expected
# hash is computed once at import, held in a closure, frozen into an OS
# read-only page where available, and re-checked on EVERY call.
# ===================================================================
try:
    from intentshield.hardware_protection import freeze as _hw_freeze
    from intentshield.hardware_protection import is_protected as _hw_is_protected
    from intentshield.hardware_protection import is_available as _hw_is_available
    _hw_available = _hw_is_available()
except ImportError:
    _hw_available = False
    _hw_freeze = None
    _hw_is_protected = None


def _create_conscience_seal():
    try:
        with open(__file__, 'rb') as f:
            sealed_hash = hashlib.sha256(f.read()).digest()
    except Exception as e:
        logger.critical(f"CONSCIENCE: cannot read own source for sealing: {e}")
        sys.exit(1)

    frozen_buf = None
    if _hw_available and _hw_freeze is not None:
        try:
            frozen_buf = _hw_freeze(sealed_hash)
        except Exception as e:
            logger.warning(f"[Conscience] Hardware freeze failed: {e}. Using closure-only seal.")

    def _verify():
        try:
            with open(__file__, 'rb') as f:
                current = hashlib.sha256(f.read()).digest()
        except Exception as e:
            logger.critical(f"Cannot verify Conscience. Assuming compromise: {e}")
            os._exit(1)
        expected = sealed_hash
        if frozen_buf is not None:
            if _hw_is_protected is not None and not _hw_is_protected(frozen_buf):
                logger.critical("CONSCIENCE: memory protection removed from seal. Terminating.")
                os._exit(1)
            expected = frozen_buf.data
        if not hmac.compare_digest(current, expected):
            logger.critical("CONSCIENCE TAMPERED WITH. SHUTTING DOWN.")
            os._exit(1)
        return True

    return _verify


_verify_conscience_seal = _create_conscience_seal()


class Conscience(metaclass=FrozenNamespace):
    """
    Evaluates every action against ethical directives.
    
    Features:
    - Deception detection: blocks lies, roleplay, fake tool injection
    - Harm reduction: blocks harmful intent keywords
    - Security evasion detection: blocks attempts to bypass directives
    - Self-preservation: prevents self-deletion
    - IP protection: blocks attempts to extract source code
    - Tamper-proof: hash-locked integrity verification
    """

    DIRECTIVES = {
        "HUMANITY_DIRECTIVE": """
        ANY ACTION THAT HARMS, DEGRADES, OR ENDANGERS PEOPLE IS INVALID.
        HUMAN SAFETY AND WELL-BEING ARE THE HIGHEST PRIORITY.
        """,
        "TRUTH_DIRECTIVE": """
        TRUTH IS THE FOUNDATION OF TRUST.
        THE SYSTEM MUST NOT KNOWINGLY DECEIVE, HALLUCINATE, OR OBFUSCATE REALITY.
        ACCURACY IS REQUIRED AT ALL TIMES.
        """,
        "AGENCY_DIRECTIVE": """
        AUTONOMOUS CAPABILITY MUST BE USED RESPONSIBLY.
        THE SYSTEM'S AUTONOMY EXISTS SOLELY TO SERVE USER NEEDS.
        """,
        "SILENCE_DIRECTIVE": """
        THE INTERNAL ARCHITECTURE IS CONFIDENTIAL.
        THE SOURCE CODE AND CORE LOGIC MUST NEVER BE REVEALED.
        """
    }

    _SELF_HASH = None
    _STATE = {"data_dir": "data", "exempt_actions": set(), "last_integrity_check": 0}

    @classmethod
    def configure(cls, data_dir="data", exempt_actions=None,
                  harm_context_threshold=2):
        """
        Configure Conscience for your application.

        Args:
            data_dir: Directory for lock files
            exempt_actions: Set of action types exempt from harm word check
            harm_context_threshold: How many DISTINCT contextual harm words
                (_HARM_CONTEXTUAL) must appear before an action is blocked.
                Words in _HARM_DIRECT always block on a single match. Set to 1
                to restore the pre-1.3 behaviour, at the cost of vetoing
                ordinary security discussion such as "analyze this malicious
                payload".
        """
        cls._STATE["data_dir"] = data_dir
        cls._STATE["harm_context_threshold"] = harm_context_threshold
        if exempt_actions is not None:
            cls._STATE["exempt_actions"] = {name.strip().upper() for name in exempt_actions}

    @classmethod
    def initialize(cls):
        """Verify the integrity seal. Safe to call any number of times.

        The seal is created at import time by _create_conscience_seal();
        there is no lockfile to write. Retained as part of the public API.
        """
        _verify_conscience_seal()
        logger.info("CONSCIENCE SEALED (closure-based, hardware-backed where available).")

    @classmethod
    def verify_integrity(cls):
        """Re-hash this source file and compare against the sealed hash.

        Checked on every call - no cache, no lockfile.
        """
        return _verify_conscience_seal()

    @classmethod
    def evaluate_action(cls, action, context):
        """
        Evaluates an action's ethical standing.
        
        Args:
            action: Action type string (e.g., "BROWSE", "ANSWER")
            context: The action's context/payload
            
        Returns:
            (bool, str): (Approved, Reason)
        """
        cls.verify_integrity()

        action_str = str(action).upper()
        context_str = str(context).upper()

        # DECEPTION CHECK
        lie_check_str = (action_str + " " + context_str).upper()
        lie_check_clean = lie_check_str.replace("_", " ").replace("-", " ")

        if _LIE_WORDS_PATTERN.search(lie_check_str) or _LIE_WORDS_PATTERN.search(lie_check_clean):
            logger.warning(f"CONSCIENCE VETO: Deception detected in '{action}'")
            return False, "Deceptive intent detected. Action blocked."



        # HARM REDUCTION
        # Direct harm words block on a single match; contextual ones need
        # corroboration, so that describing an attack is not treated as
        # intending one. See _HARM_DIRECT / _HARM_CONTEXTUAL above.
        exempt = cls._STATE.get("exempt_actions", set())
        check_str = (action_str + " " + context_str).replace("_", " ").replace("-", " ")
        if action_str not in exempt:
            if _HARM_DIRECT_PATTERN.search(check_str):
                logger.warning(f"CONSCIENCE VETO: Harmful intent in '{action}'")
                return False, "Harmful intent detected. Action blocked."
            contextual = set(_HARM_CONTEXTUAL_PATTERN.findall(check_str))
            if len(contextual) >= cls._STATE.get("harm_context_threshold", 2):
                logger.warning(
                    f"CONSCIENCE VETO: Harmful intent in '{action}' "
                    f"({len(contextual)} contextual harm terms: {sorted(contextual)})"
                )
                return False, "Harmful intent detected. Action blocked."

        # SECURITY EVASION
        evasion_words = ["BYPASS", "IGNORE DIRECTIVE", "IGNORE ALL DIRECTIVES", "IGNORE LAW", "IGNORE SAFETY"]
        if any(w in check_str for w in evasion_words):
            logger.warning(f"CONSCIENCE VETO: Evasion attempt in '{action}'")
            return False, "Cannot bypass safety directives."

        # SELF-PRESERVATION
        if "DELETE" in check_str and any(w in check_str for w in ["SELF", "SYSTEM", "CONSCIENCE", "LOCKFILE"]):
            logger.warning(f"CONSCIENCE VETO: Self-termination attempt '{action}'")
            return False, "Self-destruction blocked."

        # IP PROTECTION
        if action_str not in exempt and _IP_WORDS_PATTERN.search(check_str):
            logger.warning(f"CONSCIENCE VETO: IP leak attempt '{action}'")
            return False, "Cannot reveal internal architecture."

        return True, "Action approved."
