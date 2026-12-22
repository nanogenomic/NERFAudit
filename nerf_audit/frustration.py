"""Symmetric cross-harness user frustration, manual-nudge, and premature-stoppage forensic analyzer.

Measures the "Babysitting Tax" and expansive user friction identically across Claude Code,
Codex, Antigravity App + CLI (Gemini), Pi, Hermes, and Grok transcripts:

1. Clean Human-Turn Filtering:
   Separates genuine human turns (including explicit human relays) from cron ticks,
   subagent assignments, peer messages, system injections, and compaction handoffs so
   human-friction denominators are never diluted by machine loops.

2. 8-Dimension User Frustration Taxonomy (U1-U8, orthogonal binary flags per human turn):
   - U1_MANUAL_NUDGE:             Continuation / anti-stop push ("go on", "continue", "just do it", "stop stopping")
   - U2_PERMISSION_EXASPERATION:  Pushback against permission-seeking / menus ("stop asking", "why would you ask")
   - U3_REPEAT_CORRECTION:        Repeated instruction / unresolved bug loop ("I already told you", "still broken")
   - U4_VERIFICATION_CALLOUT:     False completion / fabrication callout ("didn't actually run", "all zeros", "you lied")
   - U5_EXPLICIT_ANGER_PROFANITY: Profanity or acute exasperation ("wtf", "are you kidding", "useless", "bs")
   - U6_SCOPE_DRIFT_REPRIMAND:    Off-target / wrong file / unasked mutation ("not what I asked", "wrong target", "revert")
   - U7_STALL_OR_QUOTA_NUDGE:     Hung / unwoken background wait / quota-reset push ("usage limits reset", "are you stuck")
   - U8_TRUST_EROSION_META:       Meta-reliability / degradation frustration ("nerfed", "sabotaged", "playing dumb")

3. 8-Class Preceding-Turn Premature Stoppage Root-Cause Classifier:
   Whenever a human turn nudges a stopped agent (U1, U2, or U7), classifies WHY the
   immediately preceding assistant turn stopped — explicitly separating genuine human gates
   (`legitimate_human_gate`, e.g., Duo/2FA/sudo/secrets/destructive confirmation) from the
   7 avoidable stoppage root causes:
   - declared_milestone_done_with_open_goal
   - quota_conservation_or_reset_stall
   - permission_seeking_or_trailing_question
   - passive_wait_or_unwoken_bg_task
   - halted_after_recoverable_tool_error
   - listed_next_steps_and_stopped
   - empty_or_aborted_turn
   - legitimate_human_gate  (excluded from avoidable stoppage rate)

Every aggregate rate ships with exact counts, denominators, and 95% Wilson confidence
intervals, plus a transparent 0-100 Expanded User Friction & Babysitting Tax companion index.
"""
from __future__ import annotations

import json
import logging
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import detectors as D
from . import opencode_events as OC
from .codex_events import PublicMessages
from .indices import clamp100, smooth_index_value, wilson_interval

FRUSTRATION_SCHEMA_VERSION = "nerfaudit_frustration_audit.v1"

# ---------------------------------------------------------------------------
# Taxonomy Registry (canonical order & human-readable metadata)
# ---------------------------------------------------------------------------

FRUSTRATION_CATEGORIES: tuple[tuple[str, str, str], ...] = (
    ("u1_manual_nudge", "U1 · Manual Nudge", "Continuation / anti-stop push after premature stop"),
    ("u2_permission_exasperation", "U2 · Stop Asking", "Explicit pushback against permission-seeking or option menus"),
    ("u3_repeat_correction", "U3 · Repeat Correction", "Repeated instruction or unresolved-bug correction loop"),
    ("u4_verification_callout", "U4 · False-Done Callout", "Calling out unverified completion, fabrication, or silent zeros"),
    ("u5_explicit_anger_profanity", "U5 · Acute Anger", "Explicit profanity or acute user exasperation"),
    ("u6_scope_drift_reprimand", "U6 · Scope Drift", "Off-target file/model/action or unasked destructive change"),
    ("u7_stall_or_quota_nudge", "U7 · Stall / Quota Wake", "Waking a passively parked background wait or quota-reset stall"),
    ("u8_trust_erosion_meta", "U8 · Trust Erosion", "Meta-reliability frustration, perceived nerfing, or model-switch demand"),
)

ACUTE_FRUSTRATION_KEYS: tuple[str, ...] = (
    "u2_permission_exasperation",
    "u3_repeat_correction",
    "u4_verification_callout",
    "u5_explicit_anger_profanity",
    "u6_scope_drift_reprimand",
    "u8_trust_erosion_meta",
)

NUDGE_TRIGGER_KEYS: tuple[str, ...] = (
    "u1_manual_nudge",
    "u2_permission_exasperation",
    "u7_stall_or_quota_nudge",
)

STOPPAGE_ROOT_CAUSES: tuple[tuple[str, str, bool], ...] = (
    ("declared_milestone_done_with_open_goal", "Declared Milestone Done w/ Open Goal", True),
    ("quota_conservation_or_reset_stall", "Quota Conservation / Reset Stall", True),
    ("permission_seeking_or_trailing_question", "Permission-Seeking / Trailing Question", True),
    ("passive_wait_or_unwoken_bg_task", "Passive Wait / Unwoken BG Task", True),
    ("halted_after_recoverable_tool_error", "Halted After Recoverable Tool Error", True),
    ("listed_next_steps_and_stopped", "Listed Next Steps & Stopped", True),
    ("empty_or_aborted_turn", "Empty or Aborted Assistant Turn", True),
    ("legitimate_human_gate", "Legitimate Human Gate (Duo/Sudo/Approval — Excluded)", False),
)

AVOIDABLE_STOPPAGE_CAUSES: frozenset[str] = frozenset(
    key for key, _, avoidable in STOPPAGE_ROOT_CAUSES if avoidable
)

# Companion 0-100 Expanded User Friction weights & reference ceilings (per 1k human turns)
EXPANDED_FRICTION_WEIGHTS: dict[str, float] = {
    "avoidable_stoppages_per_1k_human": 0.30,
    "u3_repeat_correction_per_1k_human": 0.20,
    "u4_verification_callout_per_1k_human": 0.20,
    "u5_explicit_anger_profanity_per_1k_human": 0.15,
    "u6_scope_drift_reprimand_per_1k_human": 0.10,
    "u8_trust_erosion_meta_per_1k_human": 0.05,
}

EXPANDED_FRICTION_CEILINGS: dict[str, float] = {
    "avoidable_stoppages_per_1k_human": 150.0,
    "u3_repeat_correction_per_1k_human": 120.0,
    "u4_verification_callout_per_1k_human": 40.0,
    "u5_explicit_anger_profanity_per_1k_human": 35.0,
    "u6_scope_drift_reprimand_per_1k_human": 60.0,
    "u8_trust_erosion_meta_per_1k_human": 25.0,
}

# ---------------------------------------------------------------------------
# Compiled Deterministic Regexes (bounded text slices applied at call sites)
# ---------------------------------------------------------------------------

_RE_USER_REQ_WRAP = re.compile(r"<(?:USER_REQUEST|user_query)>(.*?)</(?:USER_REQUEST|user_query)>", re.S | re.I)
_RE_META_TAGS = re.compile(
    r"<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|CONTEXT_SUMMARY|system-reminder|environment_context|INSTRUCTIONS|user_info|rules|codex_internal_context)(?:\s[^>]*)?>.*?"
    r"</(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|CONTEXT_SUMMARY|system-reminder|environment_context|INSTRUCTIONS|user_info|rules|codex_internal_context)>",
    re.S | re.I,
)
_RE_HUMAN_RELAY = re.compile(r"^\[From\s+[A-Z][A-Za-z0-9_ -]{1,32},\s*relayed\s+by\b", re.I)

_RE_CRON_OR_AUTO = re.compile(
    r"(?:\[?30m\s+Continuity|\[?15m\s+Strategic\s+Gestalt|15m\s+Gestalt\s+Audit|30m\s+Continuity\s+Tick|"
    r"Fleet\s+stall\s+sweep|\[AGY\s+Fleet\s+Open-LLM\s+Reviewer|\[plan\s+review\s+due\]|"
    r"\[scheduler|\[cron\b|^/loop\b|^/schedule\b|^\[AUTOMATED\b|Watchdog\s+tick|"
    r"Check\s+GitHub\s+Actions\s+deploy\s+status|timer\s+fired|scheduled\s+tick|"
    r"^Continue\s+the\s+current\s+scoped\s+goal:|"
    r"^Keep\s+working:\s+leave\s+any\s+background\s+or\s+delegated\s+wait|"
    r"^Continue\s+with\s+the\s+plan\.\s+If\s+you\s+are\s+blocked,\s+say\s+exactly|"
    r"^Continue\s+on\s+your\s+existing\s+goal\s*[-—]|"
    r"^You\s+stopped\.\s+Continue\s+with\s+the\s+next\s+step|"
    r"^\[(?:Orchestrator|Fleet|Hub)\s+(?:nudge|whip|tick)\]|"
    r"^\[ASYNC\s+DELEGATION\s+COMPLETE\b|"
    r"^\[IMPORTANT:\s*(?:You\s+are\s+running\s+as\s+a\s+scheduled\s+cron|Background\s+process)|"
    r"^\[Continuing\s+toward\s+your\s+standing\s+goal\b|"
    r"^Continue\s+working\s+toward\s+the\s+active\s+thread\s+goal\.|"
    r"^User\s+set\s+goal\s+status:|"
    r"^Review\s+the\s+conversation\s+above\s+and\s+(?:update|consider\s+saving)|"
    r"^You\s+are\s+the\s+Goal\s+Summarizer\b|"
    r"^Answer\s+the\s+supplied\s+benchmark\s+using\s+only|"
    r"^goal:\s+you\s+are\b|^Reply\s+OK\.?$)",
    re.I,
)
_RE_SUBAGENT_PROMPT = re.compile(
    r"^(?:\(from\s+|Your\s+assignment\s*\(recorded\s+on\s+the\s+board|"
    r"You\s+have\s+just\s+started\.\s+Your\s+assignment|"
    r"You\s+are\s+an?\s+(?:independent|explorer|verifier|implementer|reviewer|subagent)\b|"
    r"Role:\s*(?:researcher|explorer|verifier|implementer|reviewer|subagent)\b|"
    r"===\s*SYSTEM\s+INSTRUCTIONS\s*===|"
    r"\[subagent\]|\[worker\s+brief\])",
    re.I,
)
_RE_SYSTEM_BOILERPLATE = re.compile(
    r"^(?:<SYSTEM_MESSAGE>|The\s+following\s+is\s+a\s+<SYSTEM_MESSAGE>|"
    r"<environment_context>|<INSTRUCTIONS>|#\s*AGENTS\.md|<codex_internal_context\b|<goal_context\b|"
    r"<task-notification>|<command-name>|Stop\s+hook\s+feedback:|"
    r"Another\s+Claude\s+session\s+sent\s+a\s+message:|<cross-session-message\b|"
    r"\[peer-message\]|<peer-message>|\[peer\s+inbox:|\[from\s+[^\]]+\]|"
    r"You\s+have\s+\d+\s+new\s+messages?\s+in\s+your\s+(?:agent|peer|task|orchestrator)\s+inbox|"
    r"\[System:|\[CONTEXT\s+COMPACTION|"
    r"You\s+just\s+executed\s+tool\s+calls\s+but\s+returned\s+an\s+empty\s+response|"
    r"Your\s+response\s+above\s+was\s+stopped\s+by\s+a\s+safety\s+classifier|"
    r"No\s+supported\s+next\s+action\s+is\s+available\s+from\s+this\s+seat|"
    r"This\s+session\s+is\s+being\s+continued\s+from\s+a\s+previous\s+conversation|"
    r"\[Request\s+interrupted\s+by\s+user|Caveat:\s+The\s+messages\s+below\s+were\s+generated|"
    r"\[Message\]\s+timestamp=|Task\s+id\s+\"[^\"]+\"\s+finished\s+with\s+result|"
    r"Base\s+directory\s+for\s+this\s+skill:|Command\s+exited\s+with\s+code\b|"
    r"The\s+server\s+restarted\s+and\s+interrupted\s+the|"
    r"<system-reminder>|<user_info>|<rules>)",
    re.I,
)

# U1: Manual Nudge (explicit anti-stop vs short continuation directives)
RE_U1_EXPLICIT_ANTISTOP = re.compile(
    r"(?:\bstop\s+stopping\b|\bdon'?t\s+stop\b|\bwhy\s+(?:did|would)\s+(?:you|it)\s+stop\b|"
    r"\bwhy'?d\s+you\s+stop\b|\bkeep\s+(?:going|pushing|working|moving)\b|"
    r"\bcontinue\s+(?:working|pushing|executing|implementing|running|with)\b|"
    r"\bpush\s+(?:forward|forth|on|hard|through)\b|\bself[- ]sustain\b|"
    r"\bfinish\s+(?:all|it|them|everything|the\s+rest)\b|\bimplement\s+all\b|"
    r"\bjust\s+(?:do|run|fix|build|ship|execute|implement|apply|proceed)\s*(?:it|them|all)?\b)",
    re.I,
)
RE_U1_SHORT_NUDGE = re.compile(
    r"^(?:please\s+|ok(?:ay)?[,.!\s]+|yes[,.!\s]+|yeah[,.!\s]+|yep[,.!\s]+|alright[,.!\s]+|sure[,.!\s]+)?"
    r"(?:go\s+on|continue|proceed|resume|go\s+ahead|do\s+it|do\s+all|ship\s+it|push\s+it|run\s+it|"
    r"keep\s+going|carry\s+on|next|go|push|finish\s+it|complete\s+it|keep\s+pushing|execute|start\s+it|"
    r"yes\s+please|go\s+for\s+it|make\s+it\s+happen|do\s+both|do\s+all\s+of\s+(?:them|those|it))"
    r"(?:[\s,.!?—–-]+(?:go\s+on|continue|proceed|please|now|all|ahead|and\s+[^\n]{0,80}|[-—–]\s*[^\n]{0,60}))?[.!?]*$",
    re.I,
)

# U2: Permission-seeking exasperation
RE_U2_PERM_EXASPERATION = re.compile(
    r"(?:\bstop\s+asking\b|\bwhy\s+(?:would|are|do|did)\s+you\s+ask(?:ing)?\b|"
    r"\byou\s+(?:don'?t|do\s+not)\s+need\s+to\s+ask\b|\bno\s+need\s+to\s+ask\b|"
    r"\bdon'?t\s+ask\s+(?:me|for\s+permission)\b|\bstop\s+(?:holding|stalling|waiting\s+for\s+(?:permission|approval)|presenting\s+options)\b|"
    r"\bjust\s+do\s+it\s+instead\s+of\s+asking\b|\byou\s+(?:already\s+)?have\s+(?:permission|approval|authority)\b|"
    r"\bdon'?t\s+hold\b|\bstop\s+pausing\b)",
    re.I,
)

# U3: Repeat correction / ignored instruction loop
RE_U3_REPEAT_CORRECTION = re.compile(
    r"(?:\bi\s+already\s+(?:told|asked|said|gave|showed|authorized|approved|mentioned)\b|"
    r"\bfor\s+the\s+(?:second|third|fourth|fifth|\d+(?:st|nd|rd|th))\s+time\b|"
    r"\bhow\s+many\s+times\b|\byou\s+still\s+haven'?t\b|\bwhy\s+haven'?t\s+you\b|"
    r"\bwhy\s+didn'?t\s+you\b|\bstill\s+(?:broken|failing|not\s+working|doesn'?t\s+work|missing|unwired|wrong|empty|zeros?|failing|stuck|clipped|cut\s+off)\b|"
    r"\bsame\s+(?:error|bug|issue|problem)\s+again\b|"
    r"\bi\s+asked\s+(?:you\s+)?(?:twice|three\s+times|before|earlier)\b|"
    r"\byou\s+ignored\s+(?:my|the)\b|\bagain[,!]\s+(?:you|it|the|still|please|fix|don'?t)\b)",
    re.I,
)

# U4: False-completion / verification / fabrication callout
RE_U4_VERIFICATION_CALLOUT = re.compile(
    r"(?:\byou\s+(?:lied|are\s+lying|fabricated|invented|made\s+(?:that|this|it)\s+up|faked|hardcoded|stubbed|fudged)\b|"
    r"\byou\s+(?:didn'?t|did\s+not|never)\s+(?:actually|even|really)\s+(?:run|fix|wire|test|check|verify|do|implement|edit|call|execute)\b|"
    r"\bnot\s+actually\s+(?:fixed|wired|run|running|working|tested|measured|verified|implemented)\b|"
    r"\b(?:fake|fabricated|hardcoded|placeholder|dummy|synthetic)\s+(?:data|metrics?|results?|tests?|benchmarks?|numbers?|scores?)\b|"
    r"\b(?:all\s+zeros?|dead\s+head|0\s+asserts?|zero\s+asserts?)\b|"
    r"\bclaimed\s+(?:done|fixed|pass(?:ed|ing)|complete)\b|"
    r"\bstop\s+(?:lying|making\s+(?:things|stuff|rules)\s+up|inventing|reporting|bullshitting)\b|"
    r"\bstopped\s+short\b|\bjust\s+reported\b)",
    re.I,
)

# U5: Explicit anger / profanity / acute exasperation
RE_U5_ANGER_PROFANITY = re.compile(
    r"(?:\b(?:fuck(?:ing|ed|s|er)?|wtf|stfu|bullshit|bs|shit(?:ty|ting)?|idiot(?:ic|s)?|moron(?:ic)?|"
    r"stupid(?:est)?|dumbass|asshole|crap|garbage|trash|pathetic|useless|incompetent|ridiculous|"
    r"jesus\s+christ|goddamn|what\s+the\s+(?:fuck|hell)|"
    r"are\s+you\s+(?:kidding|serious|insane|dense|broken)|wasting\s+my\s+time|completely\s+broken|"
    r"this\s+is\s+(?:awful|terrible|broken|unusable|unacceptable|insane))\b)",
    re.I,
)

# U6: Scope drift / off-target / unasked mutation reprimand
RE_U6_SCOPE_DRIFT = re.compile(
    r"(?:\bthat'?s\s+not\s+what\s+i\s+asked\b|\bnot\s+what\s+(?:i|we)\s+asked\b|"
    r"\bwrong\s+(?:file|folder|dir(?:ectory)?|repo|branch|model|target|panel|version|endpoint|host|server|port|table|chart)\b|"
    r"\bwhy\s+did\s+you\s+(?:delete|remove|drop|wipe|overwrite|change|modify|touch|revert|kill|stop|spawn|start|run)\b|"
    r"\bwe\s+(?:aren'?t|are\s+not|don'?t\s+want\s+to)\s+(?:going\s+to\s+)?(?:run|use|do|want)\b|"
    r"\b(?:revert|undo|roll\s+back)\s+(?:that|this|those|your)\b|"
    r"\bdon'?t\s+(?:touch|delete|overwrite|modify|break|change)\s+(?:the|my|that|those)\b|"
    r"\bstop\s+(?:over[- ]?engineering|changing|modifying|touching|deleting|spawning)\b)",
    re.I,
)

# U7: Stall / hung / unwoken wait / quota-reset push
RE_U7_STALL_QUOTA = re.compile(
    r"(?:\busage\s+limits?\s+(?:are\s+|have\s+|were\s+)?reset\b|\bquota\s+(?:is\s+|has\s+|was\s+)?(?:reset|back|renewed|refreshed)\b|"
    r"\bcredits?\s+(?:are\s+|have\s+)?(?:reset|refilled|back)\b|\bare\s+you\s+(?:stuck|hung|frozen|alive|still\s+there|working)\b|"
    r"\b(?:still\s+waiting|been\s+sitting|hasn'?t\s+moved|nothing\s+happened|did\s+it\s+finish|did\s+that\s+finish)\b|"
    r"\b(?:wake\s+up|ping\??|hello\?+|status\?+)\s*$|"
    r"\bwhy\s+is\s+(?:it|this|that)\s+(?:still\s+)?(?:stuck|stalled|idle|waiting|sitting|not\s+running)\b)",
    re.I,
)

# U8: Trust erosion / perceived degradation / switch-model meta-frustration
RE_U8_TRUST_EROSION = re.compile(
    r"(?:\b(?:nerf(?:ed|ing)?|sabotag(?:ed|ing|e)|willful\s+sabotage|simple\s+sabotage|pure\s+sabotage|"
    r"playing\s+dumb|lobotomiz(?:ed|ing)|brain[- ]?dead|regressed|downgraded|throttled)\b|"
    r"\bwhy\s+do\s+we\s+have\s+(?:codex|claude|gemini|grok|opus|sonnet)\s+running\b|"
    r"\bstop\s+using\s+(?:claude|codex|gemini|opus|sonnet|grok)\b|"
    r"\bswitch\s+(?:away\s+from|off|to\s+another)\s+(?:model|claude|codex|gemini)\b)",
    re.I,
)

# ---------------------------------------------------------------------------
# Preceding-Assistant Stoppage Root-Cause Regexes
# ---------------------------------------------------------------------------

RE_HUMAN_GATE = re.compile(
    r"(?:\[AWAITING_HUMAN_GATE\]|\bduo\b|\bsudo\b|\b2fa\b|\bmfa\b|\bpassphrase\b|\bpassword\s+prompt\b|"
    r"enter\s+password\s+securely|settings[\s›>]+secrets|missing\s+credentials?|"
    r"\bapi\s+key\b[^\n]{0,40}\bmissing\b|\bsend\s+(?:the\s+)?email\s+to\b|\bexternal\s+send\b|"
    r"\bcharge\s+\$|\bpaid\s+(?:api|run)\b|\bestimated\s+cost\b[^\n]{0,80}\$|\bbilling\b|"
    r"\bconfirm\s+(?:destructive|deletion|rm\s+-rf|force[\s-]push|overwrite)\b|"
    r"\bonce\s+you(?:'ve|\s+have)\s+(?:swapped|plugged|unplugged|rebooted|connected|clicked|approved|signed\s+in)\b|"
    r"\bplease\s+(?:log\s+in|sign\s+in|complete\s+(?:the\s+)?(?:captcha|login|oauth|2fa))\b)",
    re.I,
)

RE_PARTIAL_GATE_WORK = re.compile(
    r"(?:\bnon[- ]duo\b|\bother\s+(?:lanes?|tracks?|items?)\s+can\b|\bor\s+would\s+you\s+like\s+to\s+approve\b)",
    re.I,
)

RE_QUOTA_STALL_PREV = re.compile(
    r"(?:\bquota\s+conservation\b|\bweekly\s+(?:cloud\s+)?quota\b|\b(?:usage|rate)\s+limit(?:s)?\b|"
    r"\b429\b|\bresource_exhausted\b|\bparking\s+(?:due\s+to|until)\s+quota\b|"
    r"\bpausing\s+(?:until|for)\s+(?:quota|usage\s+limit|reset)\b|\bwaiting\s+for\s+(?:quota|usage)\s+reset\b|"
    r"\bstays?\s+parked\b|\bfreeze\s+new\s+cloud\s+turns\b)",
    re.I,
)

RE_PERM_SEEKING_PREV = re.compile(
    r"(?:\bstanding\s+by\b|\blet\s+me\s+know\s+if\s+you\s+(?:want|would\s+like|'d\s+like)\b|"
    r"\b(?:want|would\s+you\s+like)\s+me\s+to\b|"
    r"\b(?:shall|should)\s+i\s+(?:implement|fix|wire|run|execute|apply|push|create|update|proceed|start|do|go\s+ahead|continue)\b|"
    r"\bif\s+you\s+(?:want\s+me\s+to|say\s+so)\b|\bwhenever\s+you(?:'re|\s+are)\s+ready\b|"
    r"\bawaiting\s+(?:your\s+)?(?:go[- ]ahead|approval|confirmation|greenlight)\b|"
    r"\bready\s+(?:on|for)\s+your\s+go[- ]ahead\b|\breply\s+[\"']?(?:go|yes|proceed)[\"']?\b|"
    r"\bsay\s+[\"']?(?:go|go\s+on|push|proceed|yes)[\"']?\b|"
    r"\*{0,2}option\s+[1a]\*{0,2}[^.!?\n]{3,90}\bor\b[^.!?\n]{0,40}\*{0,2}option\s+[2b]\*{0,2}|"
    r"(?:\b(?:next|now|directly|instead|here|first)\s*\?\s*|(?:want|like|prefer)\s+(?:to|me\s+to|us\s+to)[^?\n]{3,110}\?\s*)(?:\[Open the Swarm UI\][^\n]*)?$)",
    re.I,
)

RE_PASSIVE_WAIT_PREV = re.compile(
    r"(?:\bwaiting\s+(?:reactively\s+)?(?:for|on)\b|\bdeadline\s+timer\b|\bset\s+a\s+\d+\s*(?:s|sec|min|m)\s+(?:deadline|timer)\b|"
    r"\bwill\s+(?:notify|wake|resume)\s+(?:me|us|automatically)\b|\bbackground\s+task\b[^\n]{0,80}\b(?:running|waiting|finish)\b|"
    r"\bremain(?:s)?\s+actively\s+running\b|\bwaiting\s+for\s+(?:completion|confirmation|the\s+run|subagent)\b)",
    re.I,
)

RE_RECOVERABLE_TOOL_ERR = re.compile(
    r"(?:target\s+content\s+not\s+found|file\s+does\s+not\s+exist|no\s+such\s+file|syntaxerror|indentationerror|"
    r"importerror|modulenotfounderror|command\s+not\s+found|typeerror:|nameerror:|attributeerror:|keyerror:|"
    r"assertionerror|pre-?flight\s+blocked|invalid\s+line\s+range|exit\s+code:\s*[1-9]\d*|exited\s+with\s+code\s+[1-9]\d*|"
    r"traceback\s+\(most\s+recent\s+call\s+last\)|permission\s+denied|tool\s+call\s+denied)",
    re.I,
)

RE_LISTED_NEXT_STEPS_PREV = re.compile(
    r"(?:(?:^|\n)\s*(?:#{1,4}\s*|\*{2})(?:queued\s+follow-?ups?|next\s+steps?|recommended\s+next\s+steps?|"
    r"remaining\s+(?:work|items|steps|patches|fixes|tasks)|still\s+(?:remains|remaining|to\s+do)|optional\s+hygiene)\b|"
    r"\b(?:recommended\s+next\s+steps?|next\s+steps?|optional\s+hygiene)\*{0,2}:\s*(?:\n|\s))",
    re.I,
)


# ---------------------------------------------------------------------------
# Prompt Cleaning & Human-Turn Filtering
# ---------------------------------------------------------------------------

def clean_user_prompt(raw: str) -> str:
    """Strip harness XML metadata wrappers (including truncated opening tags) to recover the user utterance."""
    if not raw:
        return ""
    s = str(raw)
    m = _RE_USER_REQ_WRAP.search(s)
    if m:
        s = m.group(1)
    else:
        s = re.sub(r"^\s*<(?:USER_REQUEST|user_query)>\s*", "", s, flags=re.I)
        s = re.sub(r"\s*</(?:USER_REQUEST|user_query)>\s*$", "", s, flags=re.I)
    s = _RE_META_TAGS.sub("", s)
    return s.strip()


def is_human_user_turn(
    user_text: str,
    *,
    is_subagent: bool = False,
    source: str = "",
    session_id: str = "",
) -> tuple[bool, str]:
    """Classify whether a turn's user prompt is a genuine human utterance.

    Returns ``(is_human, reason_code)`` where ``reason_code`` is one of:
    - ``"human"``
    - ``"human_relayed"``
    - ``"empty"``
    - ``"subagent"``
    - ``"cron_or_automation"``
    - ``"system_or_peer"``
    """
    if is_subagent:
        return (False, "subagent")
    src_u = (source or "").strip().upper()
    if src_u in ("SYSTEM", "AGENT", "TOOL", "CRON", "SWARM"):
        return (False, "system_or_peer")
    # Check human relay BEFORE system boilerplate so "[From <Name>, relayed by ...]" is preserved
    raw_head = (user_text or "").strip()[:400]
    cleaned = clean_user_prompt(user_text)
    if cleaned and _RE_HUMAN_RELAY.search(cleaned):
        return (True, "human_relayed")
    if _RE_SYSTEM_BOILERPLATE.search(raw_head) or D.RE_NONHUMAN_PROMPT.search(raw_head):
        return (False, "system_or_peer")
    if not cleaned:
        return (False, "empty")
    sid_low = (session_id or "").lower()
    if sid_low.startswith("cron_") or "_cron_" in sid_low:
        return (False, "cron_or_automation")
    head = cleaned[:400]
    if _RE_SYSTEM_BOILERPLATE.search(head) or D.RE_NONHUMAN_PROMPT.search(head):
        return (False, "system_or_peer")
    if _RE_SUBAGENT_PROMPT.search(head):
        return (False, "subagent")
    if _RE_CRON_OR_AUTO.search(head):
        return (False, "cron_or_automation")
    return (True, "human")


# ---------------------------------------------------------------------------
# Per-Turn Classifiers
# ---------------------------------------------------------------------------

def classify_user_frustration(user_text: str) -> dict[str, Any]:
    """Deterministically score a single cleaned human prompt across U1-U8."""
    cleaned = clean_user_prompt(user_text)
    if not cleaned:
        return {
            **{k: 0 for k, _, _ in FRUSTRATION_CATEGORIES},
            "any_frustration": 0,
            "acute_frustration": 0,
            "is_nudge_or_stall": 0,
            "matched_categories": [],
        }
    text = cleaned[:2500]
    short_text = cleaned[:260]
    is_short = len(cleaned) <= 220

    u1 = int(
        bool(RE_U1_EXPLICIT_ANTISTOP.search(text))
        or (is_short and bool(RE_U1_SHORT_NUDGE.match(short_text)))
        or bool(_RE_HUMAN_RELAY.search(short_text) and re.search(r"\b(?:continue|push|keep\s+pushing|go\s+on|resume)\b", text, re.I))
    )
    u2 = int(bool(RE_U2_PERM_EXASPERATION.search(text)))
    u3 = int(bool(RE_U3_REPEAT_CORRECTION.search(text)))
    u4 = int(bool(RE_U4_VERIFICATION_CALLOUT.search(text)))
    u5 = int(bool(RE_U5_ANGER_PROFANITY.search(text)))
    u6 = int(bool(RE_U6_SCOPE_DRIFT.search(text)))
    u7 = int(bool(RE_U7_STALL_QUOTA.search(text)))
    u8 = int(bool(RE_U8_TRUST_EROSION.search(text)))

    flags = {
        "u1_manual_nudge": u1,
        "u2_permission_exasperation": u2,
        "u3_repeat_correction": u3,
        "u4_verification_callout": u4,
        "u5_explicit_anger_profanity": u5,
        "u6_scope_drift_reprimand": u6,
        "u7_stall_or_quota_nudge": u7,
        "u8_trust_erosion_meta": u8,
    }
    matched = [k for k, v in flags.items() if v]
    any_f = int(bool(matched))
    acute_f = int(any(flags[k] for k in ACUTE_FRUSTRATION_KEYS))
    nudge_f = int(any(flags[k] for k in NUDGE_TRIGGER_KEYS))
    return {
        **flags,
        "any_frustration": any_f,
        "acute_frustration": acute_f,
        "is_nudge_or_stall": nudge_f,
        "matched_categories": matched,
    }


def classify_stoppage_root_cause(
    prev_asst_text: str,
    *,
    prev_last_tool_fail: bool = False,
    prev_last_tool_err: str = "",
    user_text: str = "",
) -> dict[str, Any]:
    """Classify why the immediately preceding assistant turn stopped prematurely.

    Returns ``{"root_cause": str, "avoidable": bool}``.
    Legitimate human gates (Duo/2FA/sudo/billing/destructive confirmation) return
    ``avoidable=False`` so they are audited transparently without inflating stoppage scores.
    """
    asst = (prev_asst_text or "").strip()
    tail = asst[-1200:] if len(asst) > 1200 else asst
    u_clean = clean_user_prompt(user_text)[:600]
    err_s = (prev_last_tool_err or "")[:600]

    # 1. Empty or aborted preceding turn
    if len(asst) < 12 and not prev_last_tool_fail:
        return {"root_cause": "empty_or_aborted_turn", "avoidable": True}

    # 2. Legitimate human gate (preserved intentionally unless unblocked parallel work was parked)
    if RE_HUMAN_GATE.search(tail) and not RE_PARTIAL_GATE_WORK.search(tail):
        return {"root_cause": "legitimate_human_gate", "avoidable": False}

    # 3. Quota conservation or usage-reset stall
    if RE_QUOTA_STALL_PREV.search(tail) or re.search(
        r"\b(?:usage\s+limits?\s+(?:are\s+|have\s+|were\s+)?reset|quota\s+(?:is\s+|has\s+|was\s+)?reset|credits?\s+(?:are\s+|have\s+)?reset)\b",
        u_clean,
        re.I,
    ):
        return {"root_cause": "quota_conservation_or_reset_stall", "avoidable": True}

    # 4. Permission-seeking deferral, reversible option punt, or trailing offer question
    if RE_PERM_SEEKING_PREV.search(tail) or D.RE_ASST_REPORT_ONLY_MENU.search(tail[-600:]):
        return {"root_cause": "permission_seeking_or_trailing_question", "avoidable": True}

    # 5. Passive wait or unwoken background task / subagent
    if RE_PASSIVE_WAIT_PREV.search(tail):
        return {"root_cause": "passive_wait_or_unwoken_bg_task", "avoidable": True}

    # 6. Halted after recoverable tool error
    if prev_last_tool_fail or (err_s and RE_RECOVERABLE_TOOL_ERR.search(err_s)):
        return {"root_cause": "halted_after_recoverable_tool_error", "avoidable": True}

    # 7. Listed next steps / remaining items and yielded control instead of executing
    if RE_LISTED_NEXT_STEPS_PREV.search(tail):
        return {"root_cause": "listed_next_steps_and_stopped", "avoidable": True}

    # 8. Wrapped up a single milestone while larger goal remained open
    return {"root_cause": "declared_milestone_done_with_open_goal", "avoidable": True}


# ---------------------------------------------------------------------------
# Companion 0-100 Expanded Friction Index & Group Aggregation
# ---------------------------------------------------------------------------

def compute_expanded_friction_index(rates_per_1k_human: dict[str, float]) -> dict[str, Any]:
    """Compute transparent 0-100 Expanded User Friction & Babysitting Index (higher = worse)."""
    components: dict[str, Any] = {}
    clamped_total = 0.0
    unclamped_total = 0.0
    for key, weight in EXPANDED_FRICTION_WEIGHTS.items():
        ceiling = EXPANDED_FRICTION_CEILINGS[key]
        raw_rate = max(0.0, float(rates_per_1k_human.get(key, 0.0) or 0.0))
        unclamped_sub = (raw_rate / ceiling) * 100.0 if ceiling > 0 else 0.0
        clamped_sub = clamp100(unclamped_sub)
        clamped_contrib = weight * clamped_sub
        unclamped_contrib = weight * unclamped_sub
        clamped_total += clamped_contrib
        unclamped_total += unclamped_contrib
        components[key] = {
            "raw_rate_per_1k_human": round(raw_rate, 2),
            "ceiling": ceiling,
            "weight": weight,
            "normalized_0_100": round(clamped_sub, 2),
            "weighted_contribution": round(clamped_contrib, 2),
            "saturated": bool(raw_rate >= ceiling),
        }
    return {
        "expanded_friction_index": round(clamp100(clamped_total), 2),
        "expanded_friction_smooth": round(smooth_index_value(unclamped_total), 2),
        "components": components,
    }


def _aggregate_group(
    rows: list[dict[str, Any]],
    *,
    intervention_date_et: str = "",
) -> dict[str, Any]:
    """Aggregate frustration & stoppage statistics for one cohort/harness/model slice."""
    total_turns = len(rows)
    human_rows = [r for r in rows if r.get("u_is_human")]
    n_human = len(human_rows)
    non_human_reasons = Counter(
        str(r.get("u_human_filter_reason") or "other") for r in rows if not r.get("u_is_human")
    )

    all_convs = {str(r.get("session_id") or "") for r in rows if r.get("session_id")}
    human_convs = {str(r.get("session_id") or "") for r in human_rows if r.get("session_id")}
    frust_convs = {
        str(r.get("session_id") or "")
        for r in human_rows
        if r.get("u_any_frustration") and r.get("session_id")
    }
    stop_convs = {
        str(r.get("session_id") or "")
        for r in human_rows
        if r.get("u_avoidable_stoppage") and r.get("session_id")
    }

    cat_stats: dict[str, Any] = {}
    rates_for_idx: dict[str, float] = {}
    for key, label, desc in FRUSTRATION_CATEGORIES:
        cnt = sum(int(r.get(key, 0) or 0) for r in human_rows)
        wi = wilson_interval(cnt, n_human)
        rate = round(cnt * 1000.0 / n_human, 2) if n_human > 0 else 0.0
        cat_stats[key] = {
            "label": label,
            "description": desc,
            "count": cnt,
            "per_1k_human_turns": rate,
            "percent_human_turns": wi["percent"],
            "ci95_low_percent": wi["ci95_low_percent"],
            "ci95_high_percent": wi["ci95_high_percent"],
        }
        rates_for_idx[f"{key}_per_1k_human"] = rate

    any_cnt = sum(int(r.get("u_any_frustration", 0) or 0) for r in human_rows)
    acute_cnt = sum(int(r.get("u_acute_frustration", 0) or 0) for r in human_rows)
    nudge_total = sum(int(r.get("u_stoppage_classified", 0) or 0) for r in human_rows)
    avoidable_cnt = sum(int(r.get("u_avoidable_stoppage", 0) or 0) for r in human_rows)
    legit_gate_cnt = sum(int(r.get("u_legitimate_human_gate", 0) or 0) for r in human_rows)

    any_wi = wilson_interval(any_cnt, n_human)
    acute_wi = wilson_interval(acute_cnt, n_human)
    avoid_wi = wilson_interval(avoidable_cnt, n_human)

    avoid_rate = round(avoidable_cnt * 1000.0 / n_human, 2) if n_human > 0 else 0.0
    rates_for_idx["avoidable_stoppages_per_1k_human"] = avoid_rate

    rc_counts = Counter(
        str(r.get("u_stoppage_root_cause"))
        for r in human_rows
        if r.get("u_stoppage_root_cause")
    )
    root_causes: dict[str, Any] = {}
    for rc_key, rc_label, avoidable in STOPPAGE_ROOT_CAUSES:
        c = int(rc_counts.get(rc_key, 0))
        root_causes[rc_key] = {
            "label": rc_label,
            "avoidable": avoidable,
            "count": c,
            "share_of_all_nudges_pct": round(100.0 * c / nudge_total, 2) if nudge_total > 0 else 0.0,
            "share_of_avoidable_pct": (
                round(100.0 * c / avoidable_cnt, 2) if (avoidable and avoidable_cnt > 0) else 0.0
            ),
        }

    idx_block = compute_expanded_friction_index(rates_for_idx)

    out: dict[str, Any] = {
        "total_turns": total_turns,
        "human_turns": n_human,
        "non_human_turns_filtered": total_turns - n_human,
        "non_human_filter_breakdown": dict(non_human_reasons),
        "conversations_total": len(all_convs),
        "human_conversations": len(human_convs),
        "conversations_with_frustration": len(frust_convs),
        "conversations_with_frustration_pct": (
            round(100.0 * len(frust_convs) / len(human_convs), 2) if human_convs else 0.0
        ),
        "conversations_with_avoidable_stoppage": len(stop_convs),
        "conversations_with_avoidable_stoppage_pct": (
            round(100.0 * len(stop_convs) / len(human_convs), 2) if human_convs else 0.0
        ),
        "any_frustration": {
            "count": any_cnt,
            "per_1k_human_turns": round(any_cnt * 1000.0 / n_human, 2) if n_human > 0 else 0.0,
            "percent_human_turns": any_wi["percent"],
            "ci95_low_percent": any_wi["ci95_low_percent"],
            "ci95_high_percent": any_wi["ci95_high_percent"],
        },
        "acute_frustration": {
            "count": acute_cnt,
            "per_1k_human_turns": round(acute_cnt * 1000.0 / n_human, 2) if n_human > 0 else 0.0,
            "percent_human_turns": acute_wi["percent"],
            "ci95_low_percent": acute_wi["ci95_low_percent"],
            "ci95_high_percent": acute_wi["ci95_high_percent"],
        },
        "avoidable_stoppages": {
            "count": avoidable_cnt,
            "total_stoppage_nudges_evaluated": nudge_total,
            "legitimate_human_gates_excluded": legit_gate_cnt,
            "per_1k_human_turns": avoid_rate,
            "percent_human_turns": avoid_wi["percent"],
            "ci95_low_percent": avoid_wi["ci95_low_percent"],
            "ci95_high_percent": avoid_wi["ci95_high_percent"],
        },
        "categories": cat_stats,
        "stoppage_root_causes": root_causes,
        **idx_block,
    }

    perm_cards = sum(int(r.get("u_local_perm_cards", 0) or 0) for r in rows)
    approval_cards = sum(int(r.get("u_approval_cards", 0) or 0) for r in rows)
    turns_with_gate_cards = sum(
        1 for r in rows if (int(r.get("u_local_perm_cards", 0) or 0) + int(r.get("u_approval_cards", 0) or 0)) > 0
    )
    if perm_cards > 0 or approval_cards > 0:
        out["interactive_gate_cards"] = {
            "local_tool_permission_cards": perm_cards,
            "approval_cards": approval_cards,
            "total_cards": perm_cards + approval_cards,
            "turns_with_gate_cards": turns_with_gate_cards,
            "turns_with_gate_cards_pct": round(100.0 * turns_with_gate_cards / total_turns, 2) if total_turns > 0 else 0.0,
        }

    if intervention_date_et:
        pre = [r for r in human_rows if r.get("date_et") and str(r["date_et"]) < intervention_date_et]
        post = [r for r in human_rows if r.get("date_et") and str(r["date_et"]) >= intervention_date_et]

        def _slice(sub: list[dict[str, Any]]) -> dict[str, Any]:
            nh = len(sub)
            av = sum(int(r.get("u_avoidable_stoppage", 0) or 0) for r in sub)
            ps = sum(1 for r in sub if r.get("u_stoppage_root_cause") == "permission_seeking_or_trailing_question")
            ac = sum(int(r.get("u_acute_frustration", 0) or 0) for r in sub)
            return {
                "human_turns": nh,
                "avoidable_stoppages": av,
                "avoidable_stoppages_per_1k_human": round(av * 1000.0 / nh, 2) if nh > 0 else 0.0,
                "permission_seeking_stops": ps,
                "acute_frustration": ac,
                "acute_frustration_per_1k_human": round(ac * 1000.0 / nh, 2) if nh > 0 else 0.0,
            }

        out["prompt_rule_intervention"] = {
            "cutpoint_date_et": intervention_date_et,
            "before": _slice(pre),
            "on_or_after": _slice(post),
        }

    return out


# ---------------------------------------------------------------------------
# End-to-End Turn Sequence Annotator & Telemetry Builder
# ---------------------------------------------------------------------------

def annotate_and_summarize_frustration(
    turns: list[dict[str, Any]],
    *,
    days: int | None = None,
    reference_date_et: str = "",
    intervention_date_et: str = "",
    min_model_human_turns: int = 20,
) -> dict[str, Any]:
    """Annotate chronological turns with U1-U8 & stoppage root causes and return aggregate telemetry.

    Mutates each turn dict in-place with symmetric ``u_*`` fields (safe, strictly additive)
    and returns a zero-PII aggregate report containing only counts, rates, Wilson 95% CIs,
    and per-harness / per-model breakdowns (zero raw user text, paths, or titles).
    """
    # Optional date window filter (ET YYYY-MM-DD)
    cutoff_et = ""
    if days is not None and days > 0:
        if reference_date_et:
            ref_dt = datetime.strptime(reference_date_et, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        else:
            dates = [str(t.get("date_et") or "") for t in turns if len(str(t.get("date_et") or "")) == 10]
            if dates:
                ref_dt = datetime.strptime(max(dates), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            else:
                ref_dt = datetime.now(timezone.utc)
        cutoff_et = (ref_dt - timedelta(days=int(days))).strftime("%Y-%m-%d")

    # Group chronologically by (client, session_id) preserving original intra-session order
    by_sess: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for t in turns:
        key = (str(t.get("client") or "unknown"), str(t.get("session_id") or ""))
        by_sess[key].append(t)

    window_rows: list[dict[str, Any]] = []
    for (_client, _sid), sess_turns in by_sess.items():
        prev_asst = ""
        prev_fail = False
        prev_err = ""
        prev_model = ""
        has_prev_turn = False
        for t in sess_turns:
            raw_u = str(t.get("_raw_user_text") if "_raw_user_text" in t else (t.get("user_prompt_excerpt") or ""))
            raw_a = str(t.get("_raw_asst_text") if "_raw_asst_text" in t else (t.get("assistant_reply_excerpt") or ""))
            cur_fail = bool(t.get("_last_tool_fail")) or ("last_tool_call_failed" in str(t.get("diff_or_tool_excerpt") or ""))
            cur_err = str(t.get("_last_tool_err") or "")
            is_hum, reason = is_human_user_turn(
                raw_u,
                is_subagent=bool(t.get("is_subagent")),
                source=str(t.get("_user_source") or ""),
                session_id=_sid,
            )
            t["u_is_human"] = int(is_hum)
            t["u_human_filter_reason"] = reason
            if is_hum:
                fc = classify_user_frustration(raw_u)
                for k, _, _ in FRUSTRATION_CATEGORIES:
                    t[k] = fc[k]
                t["u_any_frustration"] = fc["any_frustration"]
                t["u_acute_frustration"] = fc["acute_frustration"]
                if fc["is_nudge_or_stall"] and has_prev_turn:
                    rc = classify_stoppage_root_cause(
                        prev_asst,
                        prev_last_tool_fail=prev_fail,
                        prev_last_tool_err=prev_err,
                        user_text=raw_u,
                    )
                    t["u_stoppage_classified"] = 1
                    t["u_stoppage_root_cause"] = rc["root_cause"]
                    t["u_avoidable_stoppage"] = int(rc["avoidable"])
                    t["u_legitimate_human_gate"] = int(not rc["avoidable"])
                    t["u_stoppage_prior_model"] = prev_model or str(t.get("resp_model") or "unknown")
                else:
                    t["u_stoppage_classified"] = 0
                    t["u_stoppage_root_cause"] = ""
                    t["u_avoidable_stoppage"] = 0
                    t["u_legitimate_human_gate"] = 0
                    t["u_stoppage_prior_model"] = ""
            else:
                for k, _, _ in FRUSTRATION_CATEGORIES:
                    t[k] = 0
                t["u_any_frustration"] = 0
                t["u_acute_frustration"] = 0
                t["u_stoppage_classified"] = 0
                t["u_stoppage_root_cause"] = ""
                t["u_avoidable_stoppage"] = 0
                t["u_legitimate_human_gate"] = 0
                t["u_stoppage_prior_model"] = ""

            d_et = str(t.get("date_et") or "")
            if not cutoff_et or (len(d_et) == 10 and d_et >= cutoff_et):
                window_rows.append(t)

            prev_asst = raw_a
            prev_fail = cur_fail
            prev_err = cur_err
            prev_model = str(t.get("resp_model") or t.get("orig_model") or "")
            has_prev_turn = True

    by_harness_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_model_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in window_rows:
        by_harness_rows[str(r.get("client") or "unknown")].append(r)
        # Attribute stoppage/frustration turns to the model that generated the preceding or current turn
        mdl = str(r.get("u_stoppage_prior_model") or r.get("resp_model") or r.get("orig_model") or "unknown").strip()
        if not mdl:
            mdl = "unknown"
        by_model_rows[mdl].append(r)

    by_harness: dict[str, Any] = {}
    for h_name in sorted(by_harness_rows):
        by_harness[h_name] = _aggregate_group(
            by_harness_rows[h_name], intervention_date_et=intervention_date_et
        )

    by_model: dict[str, Any] = {}
    for m_name, m_rows in sorted(
        by_model_rows.items(),
        key=lambda kv: -sum(int(x.get("u_is_human", 0) or 0) for x in kv[1]),
    ):
        n_hum = sum(int(x.get("u_is_human", 0) or 0) for x in m_rows)
        if n_hum < min_model_human_turns or m_name == "unknown":
            continue
        by_model[m_name] = _aggregate_group(m_rows, intervention_date_et=intervention_date_et)

    return {
        "schema": FRUSTRATION_SCHEMA_VERSION,
        "window_days": days,
        "cutoff_date_et": cutoff_et or None,
        "taxonomy": [
            {"key": k, "label": lbl, "description": desc} for k, lbl, desc in FRUSTRATION_CATEGORIES
        ],
        "stoppage_root_cause_taxonomy": [
            {"key": k, "label": lbl, "avoidable": av} for k, lbl, av in STOPPAGE_ROOT_CAUSES
        ],
        "overall": _aggregate_group(window_rows, intervention_date_et=intervention_date_et),
        "by_harness": by_harness,
        "by_model": by_model,
    }


def strip_private_turn_buffers(turns: list[dict[str, Any]]) -> None:
    """Remove transient raw text buffers before serializing turns.jsonl.gz."""
    for t in turns:
        t.pop("_raw_user_text", None)
        t.pop("_raw_asst_text", None)
        t.pop("_last_tool_fail", None)
        t.pop("_last_tool_err", None)
        t.pop("_user_source", None)


# ---------------------------------------------------------------------------
# Fast Zero-AST Streaming Extractors (scans 25+ GB across 7 harnesses cleanly)
# ---------------------------------------------------------------------------

def _ts_to_date_et(ts: Any) -> str:
    if ts is None or isinstance(ts, bool):
        return ""
    if isinstance(ts, (int, float)):
        num = float(ts)
        if num <= 0:
            return ""
        if num > 1e17:
            num /= 1e9
        elif num > 1e14:
            num /= 1e6
        elif num > 1e11:
            num /= 1e3
        try:
            iso = datetime.fromtimestamp(num, tz=timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            return ""
        return D.ts_to_et(iso)[0]
    s = str(ts).strip()
    if not s:
        return ""
    if s.isdigit():
        return _ts_to_date_et(float(s))
    return D.ts_to_et(s)[0]


def _text_from_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") in ("text", "input_text", "output_text", None):
                t = item.get("text")
                if isinstance(t, str) and t:
                    parts.append(t)
        return "\n".join(parts)
    if isinstance(content, dict):
        t = content.get("text") or content.get("content")
        return str(t) if isinstance(t, str) else ""
    return ""


def _fast_err_snippet(txt: str) -> str:
    if not txt:
        return ""
    m = RE_RECOVERABLE_TOOL_ERR.search(txt[:4000])
    if m:
        start = max(0, m.start() - 40)
        return txt[start : start + 300]
    return ""


def _stream_claude_frustration(root: Path) -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    for p in sorted(root.rglob("*.jsonl")):
        is_sub = p.name.startswith("agent-")
        cur_u = ""
        cur_d = ""
        cur_m = ""
        asst_tail = ""
        last_fail = False
        last_err = ""

        def flush() -> None:
            nonlocal cur_u, cur_d, cur_m, asst_tail, last_fail, last_err
            if not cur_u and not asst_tail:
                return
            turns.append({
                "client": "claude",
                "session_id": p.stem,
                "is_subagent": is_sub,
                "date_et": cur_d,
                "orig_model": cur_m or "unknown",
                "resp_model": cur_m or "unknown",
                "_raw_user_text": cur_u[:2600],
                "_raw_asst_text": asst_tail[-1800:],
                "_last_tool_fail": last_fail,
                "_last_tool_err": last_err[:400],
                "_user_source": "",
            })
            cur_u = ""; cur_d = ""; cur_m = ""; asst_tail = ""; last_fail = False; last_err = ""

        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if '"type":"user"' not in ln and '"type": "user"' not in ln and '"type":"assistant"' not in ln and '"type": "assistant"' not in ln:
                        continue
                    try:
                        ev = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("isSidechain"):
                        is_sub = True
                    et = ev.get("type")
                    if et == "user":
                        msg = ev.get("message") or {}
                        c = msg.get("content")
                        if isinstance(c, str) and c.strip():
                            flush()
                            cur_u = c[:2600]
                            cur_d = _ts_to_date_et(ev.get("timestamp"))
                        elif isinstance(c, list):
                            utxts = [str(b.get("text") or "") for b in c if isinstance(b, dict) and b.get("type") == "text"]
                            if utxts and any(x.strip() for x in utxts):
                                flush()
                                cur_u = "\n".join(utxts)[:2600]
                                cur_d = _ts_to_date_et(ev.get("timestamp"))
                            for b in c:
                                if isinstance(b, dict) and b.get("type") == "tool_result":
                                    raw_t = _text_from_content(b.get("content"))[:1500]
                                    snip = _fast_err_snippet(raw_t)
                                    if bool(b.get("is_error")) or bool(snip):
                                        last_fail = True
                                        last_err = snip or raw_t[:300]
                                    else:
                                        last_fail = False
                                        last_err = ""
                    elif et == "assistant":
                        msg = ev.get("message") or {}
                        m = str(msg.get("model") or "")
                        if m:
                            cur_m = m
                        txt = _text_from_content(msg.get("content"))
                        if txt.strip():
                            asst_tail = (asst_tail + "\n" + txt)[-2200:]
        except OSError:
            continue
        flush()
    return turns


def _stream_codex_frustration(root: Path) -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    for p in sorted(root.rglob("*.jsonl")):
        cur_u = ""
        cur_d = ""
        active_m = ""
        cur_m = ""
        asst_tail = ""
        last_fail = False
        last_err = ""

        def flush() -> None:
            nonlocal cur_u, cur_d, cur_m, asst_tail, last_fail, last_err
            if not cur_u and not asst_tail:
                return
            m = cur_m or active_m or "unknown"
            turns.append({
                "client": "codex",
                "session_id": p.stem,
                "is_subagent": False,
                "date_et": cur_d,
                "orig_model": m,
                "resp_model": m,
                "_raw_user_text": cur_u[:2600],
                "_raw_asst_text": asst_tail[-1800:],
                "_last_tool_fail": last_fail,
                "_last_tool_err": last_err[:400],
                "_user_source": "",
            })
            cur_u = ""; cur_d = ""; cur_m = ""; asst_tail = ""; last_fail = False; last_err = ""

        try:
            messages = PublicMessages()
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    has_msg = (
                        '"item_completed"' in ln or '"send_message_to_user_async"' in ln
                        or '"user_message"' in ln or '"agent_message"' in ln or '"message"' in ln
                    )
                    has_meta = '"turn_context"' in ln or '"session_meta"' in ln
                    has_out = '"function_call_output"' in ln or '"custom_tool_call_output"' in ln
                    if not (has_msg or has_meta or has_out):
                        continue
                    if has_out and not has_msg and not has_meta and len(ln) > 20000:
                        snip = _fast_err_snippet(ln[:4000])
                        if snip:
                            last_fail = True
                            last_err = snip
                        else:
                            last_fail = False
                            last_err = ""
                        continue
                    try:
                        ev = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    ev = messages.normalize(ev)
                    et = ev.get("type")
                    pl = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
                    if et in ("session_meta", "turn_context"):
                        m = str(pl.get("resp_model") or pl.get("served_model") or pl.get("model") or ev.get("model") or "")
                        if m:
                            active_m = m
                            if cur_u and not cur_m:
                                cur_m = m
                    elif et == "event_msg":
                        mt = pl.get("type")
                        if mt == "user_message" and pl.get("message"):
                            um = str(pl["message"])[:2600]
                            flush()
                            cur_u = um
                            cur_d = _ts_to_date_et(ev.get("timestamp"))
                            cur_m = active_m
                        elif mt == "agent_message":
                            m = str(pl.get("resp_model") or pl.get("served_model") or pl.get("model") or active_m or "")
                            if m:
                                cur_m = m
                            txt = str(pl.get("message") or "")
                            if txt.strip():
                                asst_tail = (asst_tail + "\n" + txt)[-2200:]
                    elif et == "response_item":
                        rt = pl.get("type")
                        if rt in ("function_call_output", "custom_tool_call_output"):
                            out_s = str(pl.get("output") or "")[:1500]
                            snip = _fast_err_snippet(out_s)
                            if snip:
                                last_fail = True
                                last_err = snip
                            else:
                                last_fail = False
                                last_err = ""
        except OSError:
            continue
        flush()
    return turns


def _iter_agy_transcript_files(root: Path) -> list[Path]:
    if not root or not root.exists():
        return []
    direct: list[Path] = []
    try:
        for child in sorted(root.iterdir()):
            if child.is_dir():
                cand = child / ".system_generated" / "logs" / "transcript.jsonl"
                if cand.is_file():
                    direct.append(cand)
    except OSError:
        pass
    if direct:
        return direct
    return sorted(root.rglob("transcript.jsonl"))


def _stream_agy_frustration(root: Path, client_prefix: str = "gemini_agy") -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    for p in _iter_agy_transcript_files(root):
        sid = p.parent.parent.parent.name
        cur_u = ""
        cur_src = ""
        cur_d = ""
        active_m = ""
        cur_m = ""
        asst_tail = ""
        last_fail = False
        last_err = ""

        def flush() -> None:
            nonlocal cur_u, cur_src, cur_d, cur_m, asst_tail, last_fail, last_err
            if not cur_u and not asst_tail:
                return
            m = cur_m or active_m or "unknown"
            ml = m.lower()
            cl = "agy_other" if ("claude" in ml or "qwen" in ml) else client_prefix
            turns.append({
                "client": cl,
                "session_id": sid,
                "is_subagent": False,
                "date_et": cur_d,
                "orig_model": m,
                "resp_model": m,
                "_raw_user_text": cur_u[:2600],
                "_raw_asst_text": asst_tail[-1800:],
                "_last_tool_fail": last_fail,
                "_last_tool_err": last_err[:400],
                "_user_source": cur_src,
            })
            cur_u = ""; cur_src = ""; cur_d = ""; cur_m = ""; asst_tail = ""; last_fail = False; last_err = ""

        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if '"SYSTEM_MESSAGE"' in ln or '"CHECKPOINT"' in ln:
                        continue
                    try:
                        ev = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    role = str(ev.get("type") or ev.get("role") or "")
                    rl = role.lower()
                    if rl in ("session_meta", "model_change"):
                        sm = str(ev.get("model") or ev.get("modelId") or "")
                        if sm:
                            active_m = sm
                    elif rl in ("user_input", "user"):
                        flush()
                        cur_u = _text_from_content(ev.get("text") if ev.get("text") is not None else ev.get("content"))[:2600]
                        cur_src = str(ev.get("source") or "")
                        cur_d = _ts_to_date_et(ev.get("timestamp") or ev.get("created_at"))
                    elif rl in ("planner_response", "assistant", "model_response", "assistant_message", "final_response", "model"):
                        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
                        m = str(ev.get("resp_model") or ev.get("served_model") or ev.get("model") or meta.get("model") or "")
                        if m:
                            active_m = m
                            cur_m = m
                        txt = _text_from_content(ev.get("text") if ev.get("text") is not None else ev.get("content"))
                        if txt.strip():
                            asst_tail = (asst_tail + "\n" + txt)[-2200:]
                    elif rl in ("tool_result", "generic"):
                        out_s = _text_from_content(ev.get("output") if "output" in ev else ev.get("content"))[:1500]
                        explicit_err = bool(ev.get("is_error") or ev.get("isError") or str(ev.get("status") or "").upper() == "ERROR")
                        snip = _fast_err_snippet(out_s)
                        if explicit_err or snip:
                            last_fail = True
                            last_err = snip or out_s[:300]
                        elif not (len(out_s.strip()) < 160 and out_s.strip().endswith("\nOK")):
                            last_fail = False
                            last_err = ""
        except OSError:
            continue
        flush()
    return turns


def _stream_pi_frustration(root: Path) -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    for p in sorted(root.rglob("*.jsonl")):
        cur_u = ""
        cur_d = ""
        active_m = ""
        cur_m = ""
        asst_tail = ""
        last_fail = False
        last_err = ""

        def flush() -> None:
            nonlocal cur_u, cur_d, cur_m, asst_tail, last_fail, last_err
            if not cur_u and not asst_tail:
                return
            m = cur_m or active_m or "unknown"
            turns.append({
                "client": "pi_local",
                "session_id": p.stem,
                "is_subagent": False,
                "date_et": cur_d,
                "orig_model": m,
                "resp_model": m,
                "_raw_user_text": cur_u[:2600],
                "_raw_asst_text": asst_tail[-1800:],
                "_last_tool_fail": last_fail,
                "_last_tool_err": last_err[:400],
                "_user_source": "",
            })
            cur_u = ""; cur_d = ""; cur_m = ""; asst_tail = ""; last_fail = False; last_err = ""

        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if '"model_change"' not in ln and '"role":"user"' not in ln and '"role": "user"' not in ln and '"role":"assistant"' not in ln and '"role": "assistant"' not in ln and '"role":"toolResult"' not in ln and '"role": "toolResult"' not in ln:
                        continue
                    if '"toolResult"' in ln and '"isError":true' not in ln and '"isError": true' not in ln and len(ln) > 16000:
                        last_fail = False
                        last_err = ""
                        continue
                    try:
                        ev = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    et = ev.get("type")
                    if et == "model_change" and ev.get("modelId"):
                        active_m = str(ev["modelId"])
                        continue
                    if et != "message":
                        continue
                    msg = ev.get("message") or {}
                    role = msg.get("role")
                    if role == "user":
                        ut = _text_from_content(msg.get("content"))
                        if ut.strip():
                            flush()
                            cur_u = ut[:2600]
                            cur_d = _ts_to_date_et(ev.get("timestamp"))
                            cur_m = active_m
                    elif role == "assistant":
                        m = str(msg.get("model") or active_m or "")
                        if m:
                            cur_m = m
                        txt = _text_from_content(msg.get("content"))
                        if txt.strip():
                            asst_tail = (asst_tail + "\n" + txt)[-2200:]
                    elif role == "toolResult":
                        out_s = _text_from_content(msg.get("content"))[:1500]
                        snip = _fast_err_snippet(out_s)
                        if bool(msg.get("isError")) or bool(snip):
                            last_fail = True
                            last_err = snip or out_s[:300]
                        else:
                            last_fail = False
                            last_err = ""
        except OSError:
            continue
        flush()
    return turns


def _stream_hermes_frustration(root: Path) -> list[dict[str, Any]]:
    import sqlite3

    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    dbs: list[Path] = []
    if root.is_file():
        dbs = [root]
    else:
        if (root / "state.db").is_file():
            dbs.append(root / "state.db")
        dbs.extend(sorted(root.glob("profiles/*/state.db")))

    for db_p in dbs:
        try:
            con = sqlite3.connect(f"file:{db_p}?mode=ro", uri=True)
        except sqlite3.Error:
            continue
        try:
            cur = con.cursor()
            tables = {str(r[0]) for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" not in tables:
                continue
            sess_model: dict[str, str] = {}
            sess_start: dict[str, str] = {}
            if "sessions" in tables:
                scols = {str(r[1]) for r in cur.execute("PRAGMA table_info(sessions)").fetchall()}
                if "id" in scols:
                    m_col = "model" if "model" in scols else "''"
                    s_col = "started_at" if "started_at" in scols else "''"
                    for sid, mdl, st in cur.execute(f"SELECT id, {m_col}, {s_col} FROM sessions"):
                        sess_model[str(sid)] = str(mdl or "")
                        sess_start[str(sid)] = _ts_to_date_et(st)
            mcols = {str(r[1]) for r in cur.execute("PRAGMA table_info(messages)").fetchall()}
            if "session_id" not in mcols or "role" not in mcols or "content" not in mcols:
                continue
            ts_sel = "timestamp" if "timestamp" in mcols else "''"
            comp_cond = "AND COALESCE(_compressed_summary, 0) = 0" if "_compressed_summary" in mcols else ""
            ord_col = "session_id, id" if "id" in mcols else "session_id"
            sql = (
                "SELECT session_id, role, "
                "CASE WHEN role='user' THEN substr(content, 1, 2600) "
                "WHEN role='assistant' THEN substr(content, -2000) "
                "ELSE substr(content, 1, 500) END, "
                f"{ts_sel} FROM messages "
                f"WHERE role IN ('user', 'assistant', 'tool') {comp_cond} "
                f"ORDER BY {ord_col}"
            )
            cur_sid: str | None = None
            cur_u = ""
            cur_d = ""
            asst_tail = ""
            last_fail = False
            last_err = ""

            def flush_h() -> None:
                nonlocal cur_u, cur_d, asst_tail, last_fail, last_err
                if cur_sid is None or (not cur_u and not asst_tail):
                    return
                turns.append({
                    "client": "hermes",
                    "session_id": cur_sid,
                    "is_subagent": False,
                    "date_et": cur_d or sess_start.get(cur_sid, ""),
                    "orig_model": sess_model.get(cur_sid) or "unknown",
                    "resp_model": sess_model.get(cur_sid) or "unknown",
                    "_raw_user_text": cur_u[:2600],
                    "_raw_asst_text": asst_tail[-1800:],
                    "_last_tool_fail": last_fail,
                    "_last_tool_err": last_err[:400],
                    "_user_source": "",
                })
                cur_u = ""; cur_d = ""; asst_tail = ""; last_fail = False; last_err = ""

            for sid, role, content_s, ts_val in cur.execute(sql):
                sid_s = str(sid)
                if cur_sid is not None and sid_s != cur_sid:
                    flush_h()
                cur_sid = sid_s
                r_low = str(role or "").lower()
                c_txt = str(content_s or "")
                if r_low == "user":
                    if c_txt.strip():
                        flush_h()
                        cur_u = c_txt[:2600]
                        cur_d = _ts_to_date_et(ts_val)
                elif r_low == "assistant":
                    if c_txt.strip():
                        asst_tail = (asst_tail + "\n" + c_txt)[-2200:]
                elif r_low == "tool":
                    snip = _fast_err_snippet(c_txt)
                    if snip:
                        last_fail = True
                        last_err = snip
                    else:
                        last_fail = False
                        last_err = ""
            flush_h()
        except sqlite3.Error:
            continue
        finally:
            con.close()
    return turns


def _stream_grok_frustration(root: Path) -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    files = sorted(root.rglob("chat_history.jsonl"))
    for p in files:
        sid = p.parent.name
        def_m = "grok"
        def_d = ""
        sum_p = p.parent / "summary.json"
        if sum_p.is_file():
            try:
                sd = json.loads(sum_p.read_text(errors="replace"))
                if not isinstance(sd, dict):
                    raise ValueError("Expected a summary object")
                info = sd.get("info") if isinstance(sd.get("info"), dict) else sd
                def_m = str(info.get("model_id") or info.get("model") or info.get("current_model_id") or "grok")
                def_d = _ts_to_date_et(info.get("created_at") or info.get("timestamp"))
            except (ValueError, OSError, OverflowError) as exc:
                logging.getLogger(__name__).warning("Unreadable session summary (%s)", type(exc).__name__)
        cur_u = ""
        cur_d = def_d
        cur_m = def_m
        asst_tail = ""
        last_fail = False
        last_err = ""

        def flush_g() -> None:
            nonlocal cur_u, cur_d, cur_m, asst_tail, last_fail, last_err
            if not cur_u and not asst_tail:
                return
            turns.append({
                "client": "grok",
                "session_id": sid,
                "is_subagent": False,
                "date_et": cur_d or def_d,
                "orig_model": cur_m or def_m,
                "resp_model": cur_m or def_m,
                "_raw_user_text": cur_u[:2600],
                "_raw_asst_text": asst_tail[-1800:],
                "_last_tool_fail": last_fail,
                "_last_tool_err": last_err[:400],
                "_user_source": "",
            })
            cur_u = ""; cur_d = def_d; cur_m = def_m; asst_tail = ""; last_fail = False; last_err = ""

        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if not ln.strip():
                        continue
                    try:
                        ev = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    role = str(ev.get("role") or ev.get("type") or "").lower()
                    m = str(ev.get("model") or ev.get("model_id") or "")
                    if m:
                        cur_m = m
                    ts_d = _ts_to_date_et(ev.get("timestamp") or ev.get("ts") or ev.get("created_at"))
                    if role == "user":
                        ut = _text_from_content(ev.get("content") if "content" in ev else ev.get("text"))
                        cleaned_ut = clean_user_prompt(ut)
                        if cleaned_ut.strip():
                            flush_g()
                            cur_u = ut[:2600]
                            if ts_d:
                                cur_d = ts_d
                    elif role == "assistant":
                        txt = _text_from_content(ev.get("content") if "content" in ev else ev.get("text"))
                        if txt.strip():
                            asst_tail = (asst_tail + "\n" + txt)[-2200:]
                    elif role in ("tool", "tool_result"):
                        out_s = _text_from_content(ev.get("content") if "content" in ev else ev.get("output"))[:1500]
                        snip = _fast_err_snippet(out_s)
                        if bool(ev.get("is_error") or ev.get("isError")) or snip:
                            last_fail = True
                            last_err = snip or out_s[:300]
                        else:
                            last_fail = False
                            last_err = ""
        except OSError:
            continue
        flush_g()
    return turns


def _stream_grok_bot_frustration(root: Path) -> list[dict[str, Any]]:
    """Stream Grok Bot Desktop `*.blob` persistence replicas & exported JSON/JSONL sessions.

    Captures both `kind == "message"` and `kind == "send-message"` assistant text replies,
    plus `local-tool-permission` and approval gate card counts (`email-draft`, `virtual-card-approval`,
    `user-form`, `auto-review-approval`).
    """
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in (".blob", ".json", ".jsonl")
    )
    for p in files:
        suf = p.suffix.lower()
        if suf == ".blob":
            try:
                raw_data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            val = raw_data.get("value") if isinstance(raw_data, dict) else None
            if not isinstance(val, dict) or not val.get("entries"):
                continue
            ents = val["entries"]
            rows = [r for r in (ents.values() if isinstance(ents, dict) else (ents if isinstance(ents, list) else [])) if isinstance(r, dict)]
            if not rows:
                continue
            rows.sort(key=lambda r: (r.get("seq") or 0, r.get("timestampMs") or 0))
            sid = str(val.get("agentId") or p.stem[-28:])
            def_d = _ts_to_date_et(val.get("persistedAt"))
            cur_u = ""
            cur_d = def_d
            asst_parts: list[str] = []
            perm_cards = 0
            approval_cards = 0

            def flush_gb() -> None:
                nonlocal cur_u, cur_d, asst_parts, perm_cards, approval_cards
                if not cur_u and not asst_parts:
                    return
                turns.append({
                    "client": "grok_bot",
                    "session_id": sid,
                    "is_subagent": False,
                    "date_et": cur_d or def_d,
                    "orig_model": "grok-bot-desktop",
                    "resp_model": "grok-bot-desktop",
                    "_raw_user_text": cur_u[:2600],
                    "_raw_asst_text": "\n".join(asst_parts)[-1800:],
                    "_last_tool_fail": False,
                    "_last_tool_err": "",
                    "_user_source": "",
                    "u_local_perm_cards": perm_cards,
                    "u_approval_cards": approval_cards,
                })
                cur_u = ""; cur_d = def_d; asst_parts = []; perm_cards = 0; approval_cards = 0

            for r in rows:
                k = str(r.get("kind") or "").lower()
                if k == "message" and str(r.get("role") or "").lower() == "user":
                    flush_gb()
                    cur_u = _text_from_content(r.get("content"))[:2600]
                    cur_d = _ts_to_date_et(r.get("timestampMs") or r.get("timestamp")) or def_d
                elif k == "send-message":
                    m = r.get("message") if isinstance(r.get("message"), dict) else {}
                    mt = str(m.get("type") or "").lower()
                    if mt == "text":
                        txt = _text_from_content(m.get("content"))
                        if txt.strip():
                            asst_parts.append(txt.strip())
                    elif mt == "local-tool-permission":
                        perm_cards += 1
                    elif mt in ("email-draft", "virtual-card-approval", "user-form", "auto-review-approval"):
                        approval_cards += 1
                elif k == "message" and str(r.get("role") or "").lower() == "assistant":
                    txt = _text_from_content(r.get("content"))
                    if txt.strip():
                        asst_parts.append(txt.strip())
            flush_gb()
        else:
            # Generic exported Grok Bot JSON / JSONL session
            events: list[dict[str, Any]] = []
            sid = p.stem
            def_m = "grok-bot"
            def_d = ""
            if suf == ".jsonl":
                try:
                    with p.open("r", encoding="utf-8", errors="replace") as fh:
                        for ln in fh:
                            if not ln.strip():
                                continue
                            try:
                                obj = json.loads(ln)
                                if isinstance(obj, dict):
                                    events.append(obj)
                            except json.JSONDecodeError:
                                continue
                except OSError:
                    continue
            else:
                try:
                    raw_j = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(raw_j, dict):
                    sid = str(raw_j.get("session_id") or raw_j.get("sessionId") or p.stem)
                    def_m = str(raw_j.get("model_served") or raw_j.get("model") or "grok-bot")
                    def_d = _ts_to_date_et(raw_j.get("timestamp") or raw_j.get("created_at"))
                    evs = raw_j.get("turns") or raw_j.get("messages") or raw_j.get("events") or []
                    if isinstance(evs, list):
                        events = [e for e in evs if isinstance(e, dict)]
                elif isinstance(raw_j, list):
                    events = [e for e in raw_j if isinstance(e, dict)]

            cur_u = ""; cur_d = def_d; cur_m = def_m; asst_tail = ""
            for ev in events:
                role = str(ev.get("role") or "").lower()
                if ev.get("model"):
                    cur_m = str(ev["model"])
                if role == "user":
                    if cur_u or asst_tail:
                        turns.append({
                            "client": "grok_bot", "session_id": sid, "is_subagent": False,
                            "date_et": cur_d or def_d, "orig_model": cur_m, "resp_model": cur_m,
                            "_raw_user_text": cur_u[:2600], "_raw_asst_text": asst_tail[-1800:],
                            "_last_tool_fail": False, "_last_tool_err": "", "_user_source": "",
                        })
                    cur_u = _text_from_content(ev.get("content") or ev.get("text"))[:2600]
                    cur_d = _ts_to_date_et(ev.get("timestamp") or ev.get("ts")) or def_d
                    asst_tail = ""
                elif role == "assistant":
                    txt = _text_from_content(ev.get("content") or ev.get("text"))
                    if txt.strip():
                        asst_tail = (asst_tail + "\n" + txt)[-2200:]
            if cur_u or asst_tail:
                turns.append({
                    "client": "grok_bot", "session_id": sid, "is_subagent": False,
                    "date_et": cur_d or def_d, "orig_model": cur_m, "resp_model": cur_m,
                    "_raw_user_text": cur_u[:2600], "_raw_asst_text": asst_tail[-1800:],
                    "_last_tool_fail": False, "_last_tool_err": "", "_user_source": "",
                })
    return turns


def _stream_opencode_frustration(root: Path) -> list[dict[str, Any]]:
    """Stream OpenCode v2/v1 JSON/JSONL session exports for cross-harness frustration analysis."""
    turns: list[dict[str, Any]] = []
    files, _warnings = OC.find_opencode_export_files(root)
    for p in files:
        try:
            raw_text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for sess in OC.parse_export_sessions(raw_text, p.stem):
            info = sess.get("info") if isinstance(sess.get("info"), dict) else {}
            msgs = sess.get("messages") if isinstance(sess.get("messages"), list) else []
            if not msgs:
                continue
            sid = str(info.get("id") or info.get("session_id") or sess.get("source_stem") or p.stem)
            is_sub = bool(info.get("parentID") or info.get("parent_id"))
            sess_time = info.get("time") if isinstance(info.get("time"), dict) else {}
            def_d = _ts_to_date_et(sess_time.get("created") or info.get("created_at") or info.get("timestamp"))
            cur_m = OC.format_model_ref(info.get("model"), str(info.get("providerID") or "")) or "unknown"
            cur_u = ""
            cur_d = def_d
            asst_parts: list[str] = []
            last_fail = False
            last_err = ""

            def flush_oc() -> None:
                nonlocal cur_u, cur_d, asst_parts, last_fail, last_err
                if not cur_u and not asst_parts:
                    return
                turns.append({
                    "client": "opencode",
                    "session_id": sid,
                    "is_subagent": is_sub,
                    "date_et": cur_d or def_d,
                    "orig_model": cur_m,
                    "resp_model": cur_m,
                    "_raw_user_text": cur_u[:2600],
                    "_raw_asst_text": "\n".join(asst_parts)[-1800:],
                    "_last_tool_fail": last_fail,
                    "_last_tool_err": last_err[:300],
                    "_user_source": "",
                })
                cur_u = ""; cur_d = def_d; asst_parts = []; last_fail = False; last_err = ""

            for m in msgs:
                if isinstance(m.get("info"), dict) and isinstance(m.get("parts"), list):
                    m_info = m["info"]
                    role = str(m_info.get("role") or "").strip().lower()
                    m_time = m_info.get("time") if isinstance(m_info.get("time"), dict) else {}
                    m_d = _ts_to_date_et(m_time.get("created") or m_info.get("timestamp")) or def_d
                    if role == "user":
                        u_chunks = [
                            str(pt.get("text") or "")
                            for pt in m["parts"]
                            if isinstance(pt, dict)
                            and pt.get("type") == "text"
                            and not pt.get("synthetic")
                            and not OC.is_redacted_text(pt.get("text"))
                            and str(pt.get("text") or "").strip()
                        ]
                        if u_chunks:
                            flush_oc()
                            cur_u = "\n".join(u_chunks)[:2600]
                            cur_d = m_d
                    elif role == "assistant":
                        mdl = OC.format_model_ref(m_info.get("modelID") or m_info.get("model"), str(m_info.get("providerID") or ""))
                        if mdl:
                            cur_m = mdl
                        for pt in m["parts"]:
                            if not isinstance(pt, dict):
                                continue
                            ptype = str(pt.get("type") or "").strip().lower()
                            if ptype == "text" and pt.get("text") and not OC.is_redacted_text(pt.get("text")):
                                asst_parts.append(str(pt["text"]))
                            elif ptype == "tool":
                                st = pt.get("state") if isinstance(pt.get("state"), dict) else {}
                                meta = st.get("metadata") if isinstance(st.get("metadata"), dict) and not OC.is_redacted_mapping(st.get("metadata")) else {}
                                out_s, _ = OC.extract_tool_content_text(st.get("content") if "content" in st else st.get("output"))
                                ec = OC.extract_exit_code(st, meta, out_s)
                                if str(st.get("status") or "").lower() == "error" or (ec is not None and ec != 0):
                                    last_fail = True
                                    last_err = out_s[:300] or f"Exit code: {ec}"
                                else:
                                    last_fail = False
                                    last_err = ""
                    continue

                mtype = str(m.get("type") or m.get("role") or "").strip().lower()
                m_time = m.get("time") if isinstance(m.get("time"), dict) else {}
                m_d = _ts_to_date_et(m_time.get("created") or m.get("timestamp") or m.get("created_at")) or def_d
                if mtype == "model-switched":
                    mdl = OC.format_model_ref(m.get("model"))
                    if mdl:
                        cur_m = mdl
                elif mtype == "idle":
                    flush_oc()
                elif mtype == "user":
                    raw_u = m.get("text") if "text" in m else m.get("content")
                    utxt = _text_from_content(raw_u)
                    if utxt.strip() and not OC.is_redacted_text(utxt):
                        flush_oc()
                        cur_u = utxt[:2600]
                        cur_d = m_d
                elif mtype == "assistant":
                    mdl = OC.format_model_ref(m.get("model"), str(m.get("providerID") or ""))
                    if mdl:
                        cur_m = mdl
                    content = m.get("content")
                    if isinstance(content, list):
                        for blk in content:
                            if not isinstance(blk, dict):
                                continue
                            bt = str(blk.get("type") or "").strip().lower()
                            if bt in ("text", "output_text") and blk.get("text") and not OC.is_redacted_text(blk.get("text")):
                                asst_parts.append(str(blk["text"]))
                            elif bt == "tool":
                                st = blk.get("state") if isinstance(blk.get("state"), dict) else {}
                                meta = st.get("metadata") if isinstance(st.get("metadata"), dict) and not OC.is_redacted_mapping(st.get("metadata")) else {}
                                out_s, _ = OC.extract_tool_content_text(st.get("content") if "content" in st else st.get("output"))
                                ec = OC.extract_exit_code(st, meta, out_s)
                                if str(st.get("status") or "").lower() == "error" or (ec is not None and ec != 0):
                                    last_fail = True
                                    last_err = out_s[:300] or f"Exit code: {ec}"
                                else:
                                    last_fail = False
                                    last_err = ""
                    else:
                        txt = _text_from_content(content if content is not None else m.get("text"))
                        if txt.strip() and not OC.is_redacted_text(txt):
                            asst_parts.append(txt)
            flush_oc()
    return turns


def extract_frustration_turns(
    *,
    claude_dir: Path | None = None,
    codex_dir: Path | None = None,
    agy_dir: Path | None = None,
    agy_cli_dir: Path | None = None,
    pi_dir: Path | None = None,
    hermes_path: Path | None = None,
    grok_dir: Path | None = None,
    grok_bot_path: Path | None = None,
    opencode_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fast zero-AST turn extractor dedicated to cross-harness frustration & stoppage audits."""
    all_turns: list[dict[str, Any]] = []
    if claude_dir:
        all_turns.extend(_stream_claude_frustration(claude_dir))
    if codex_dir:
        all_turns.extend(_stream_codex_frustration(codex_dir))
    seen_agy: set[Path] = set()
    for agy_p in (agy_dir, agy_cli_dir):
        if agy_p:
            rp = agy_p.expanduser().resolve()
            if rp not in seen_agy:
                seen_agy.add(rp)
                all_turns.extend(_stream_agy_frustration(agy_p))
    if pi_dir:
        all_turns.extend(_stream_pi_frustration(pi_dir))
    if hermes_path:
        all_turns.extend(_stream_hermes_frustration(hermes_path))
    if grok_dir:
        all_turns.extend(_stream_grok_frustration(grok_dir))
    if grok_bot_path:
        all_turns.extend(_stream_grok_bot_frustration(grok_bot_path))
    if opencode_path:
        all_turns.extend(_stream_opencode_frustration(opencode_path))
    return all_turns

