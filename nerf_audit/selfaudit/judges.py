"""LLM judge backends for the NERFAudit Anti-Rebranding Novelty Gate.

Supported backends (no proprietary cloud dependencies required):

  local / qwen4  An OpenAI-compatible local or remote endpoint (default:
                 `NERFAUDIT_LOCAL_JUDGE_URL`, `OPENAI_BASE_URL`, or
                 `http://127.0.0.1:8000/v1`; model `NERFAUDIT_LOCAL_JUDGE_MODEL`,
                 default `qwen4-35b-a3b`). Read-only POST `/chat/completions`;
                 strips `<think>...</think>` and ignores `reasoning_content`.
  flashnext      Secondary OpenAI-compatible cross-judge endpoint (default:
                 `NERFAUDIT_SECOND_JUDGE_URL`, `NERFAUDIT_LOCAL_JUDGE_URL`,
                 `OPENAI_BASE_URL`, or `http://127.0.0.1:8000/v1`; model
                 `NERFAUDIT_SECOND_JUDGE_MODEL`, default `qwen38-flash-next`).
  dual_local     Queries BOTH `qwen4` (primary mechanism decomposer & judge) and
                 `flashnext` (independent cross-judge), setting
                 `needs_human_review: True` if their verdicts disagree.
  codex          Optional `codex exec` in an isolated read-only sandbox with
                 web search and MCP disabled.

Single-judge backends return `{"ok", "text", "json", "judge", "wall_s", "error"}`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_LOCAL_URL = "http://127.0.0.1:8000/v1"


def _env_first(keys: Sequence[str], default: str) -> str:
    for key in keys:
        val = os.environ.get(key)
        if val and val.strip():
            return val.strip()
    return default


CODEX_BIN = _env_first(
    ("NERFAUDIT_CODEX_BIN", "SELFAUDIT_CODEX_BIN"),
    shutil.which("codex") or "codex",
)
CODEX_MODEL = _env_first(("NERFAUDIT_CODEX_MODEL", "SELFAUDIT_CODEX_MODEL"), "gpt-6.2-astra")

FLASH_DEFAULT_URL = DEFAULT_LOCAL_URL
FLASH_FALLBACK_URL = _env_first(
    ("NERFAUDIT_SECOND_JUDGE_FALLBACK_URL", "SELFAUDIT_FLASHNEXT_FALLBACK_URL", "OPENAI_BASE_URL"),
    DEFAULT_LOCAL_URL,
)
FLASH_URL = _env_first(
    ("NERFAUDIT_SECOND_JUDGE_URL", "SELFAUDIT_FLASHNEXT_URL", "NERFAUDIT_LOCAL_JUDGE_URL", "OPENAI_BASE_URL"),
    FLASH_DEFAULT_URL,
)
FLASH_MODEL = _env_first(
    ("NERFAUDIT_SECOND_JUDGE_MODEL", "SELFAUDIT_FLASHNEXT_MODEL"),
    "qwen38-flash-next",
)

QWEN4_URL = _env_first(
    ("NERFAUDIT_LOCAL_JUDGE_URL", "SELFAUDIT_QWEN4_URL", "OPENAI_BASE_URL"),
    DEFAULT_LOCAL_URL,
)
QWEN4_MODEL = _env_first(
    ("NERFAUDIT_LOCAL_JUDGE_MODEL", "SELFAUDIT_QWEN4_MODEL"),
    "qwen4-35b-a3b",
)

_INITIAL_FLASH_FALLBACK_URL = FLASH_FALLBACK_URL
_INITIAL_FLASH_URL = FLASH_URL
_INITIAL_FLASH_MODEL = FLASH_MODEL
_INITIAL_QWEN4_URL = QWEN4_URL
_INITIAL_QWEN4_MODEL = QWEN4_MODEL


def _effective(current: str, initial: str, env_keys: Sequence[str], default: str) -> str:
    if current != initial:
        return current
    return _env_first(env_keys, default)


def _effective_qwen4_url() -> str:
    return _effective(
        QWEN4_URL,
        _INITIAL_QWEN4_URL,
        ("NERFAUDIT_LOCAL_JUDGE_URL", "SELFAUDIT_QWEN4_URL", "OPENAI_BASE_URL"),
        DEFAULT_LOCAL_URL,
    )


def _effective_qwen4_model() -> str:
    return _effective(
        QWEN4_MODEL,
        _INITIAL_QWEN4_MODEL,
        ("NERFAUDIT_LOCAL_JUDGE_MODEL", "SELFAUDIT_QWEN4_MODEL"),
        "qwen4-35b-a3b",
    )


def _effective_flash_url() -> str:
    return _effective(
        FLASH_URL,
        _INITIAL_FLASH_URL,
        ("NERFAUDIT_SECOND_JUDGE_URL", "SELFAUDIT_FLASHNEXT_URL", "NERFAUDIT_LOCAL_JUDGE_URL", "OPENAI_BASE_URL"),
        FLASH_DEFAULT_URL,
    )


def _effective_flash_fallback_url() -> str:
    return _effective(
        FLASH_FALLBACK_URL,
        _INITIAL_FLASH_FALLBACK_URL,
        ("NERFAUDIT_SECOND_JUDGE_FALLBACK_URL", "SELFAUDIT_FLASHNEXT_FALLBACK_URL", "OPENAI_BASE_URL"),
        DEFAULT_LOCAL_URL,
    )


def _effective_flash_model() -> str:
    return _effective(
        FLASH_MODEL,
        _INITIAL_FLASH_MODEL,
        ("NERFAUDIT_SECOND_JUDGE_MODEL", "SELFAUDIT_FLASHNEXT_MODEL"),
        "qwen38-flash-next",
    )


def _effective_api_key() -> Optional[str]:
    for key in ("NERFAUDIT_LOCAL_JUDGE_API_KEY", "OPENAI_API_KEY"):
        val = os.environ.get(key)
        if val and val.strip():
            return val.strip()
    return None


def strip_think(text: str) -> str:
    """Remove `<think>...</think>` blocks (and orphaned `</think>` prefixes)."""
    if not text:
        return ""
    t = re.sub(r"(?is)<think>.*?</think>", "", text)
    if "</think>" in t.lower():
        t = re.split(r"(?i)</think>", t, maxsplit=1)[-1]
    t = re.sub(r"(?is)<think>.*$", "", t)
    return t.strip()


def parse_json(text: str) -> Optional[Any]:
    """First JSON object/array in text (tolerates <think>, fences, and prose)."""
    if not text:
        return None
    t = strip_think(text)
    t = re.sub(r"```(?:json)?", "", t)
    for opener, closer in (("{", "}"), ("[", "]")):
        i = t.find(opener)
        while i != -1:
            depth, instr, esc = 0, False, False
            for j in range(i, len(t)):
                ch = t[j]
                if instr:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        instr = False
                    continue
                if ch == '"':
                    instr = True
                elif ch == opener:
                    depth += 1
                elif ch == closer:
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(t[i:j + 1])
                        except json.JSONDecodeError:
                            break
            i = t.find(opener, i + 1)
    return None


def codex(prompt: str, effort: str = "high", timeout_s: int = 900, attempts: int = 3) -> Dict[str, Any]:
    t0 = time.time()
    last = None
    root = Path(tempfile.mkdtemp(prefix="nerfaudit_codex_"))
    try:
        ch = root / "codex_home"
        ch.mkdir()
        auth = Path.home() / ".codex" / "auth.json"
        if auth.exists():
            os.symlink(str(auth), str(ch / "auth.json"))
        (ch / "config.toml").write_text(f'model = "{CODEX_MODEL}"\nweb_search = "disabled"\n')
        cwd = root / "empty"
        cwd.mkdir()
        out = root / "last.txt"
        env = os.environ.copy()
        env["CODEX_HOME"] = str(ch)
        for k in ("OPENAI_BASE_URL", "OPENAI_API_KEY"):
            env.pop(k, None)
        cmd = [
            CODEX_BIN, "exec", "-m", CODEX_MODEL, "-c", f"model_reasoning_effort={effort}",
            "-c", "mcp_servers={}", "-s", "read-only", "--skip-git-repo-check",
            "--ephemeral", "-o", str(out), "-",
        ]
        for a in range(1, attempts + 1):
            if out.exists():
                out.unlink()
            try:
                p = subprocess.run(cmd, input=prompt, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout_s)
            except subprocess.TimeoutExpired:
                last = f"timeout {timeout_s}s"
                continue
            txt = out.read_text(errors="replace").strip() if out.exists() else ""
            if p.returncode == 0 and txt:
                return {
                    "ok": True,
                    "text": txt,
                    "json": parse_json(txt),
                    "judge": f"codex:{CODEX_MODEL}@{effort}",
                    "wall_s": round(time.time() - t0, 1),
                    "error": None,
                }
            comb = (p.stderr or "") + (p.stdout or "")
            last = f"rc={p.returncode} {comb[-300:]}"
            time.sleep((60 if re.search(r"(?i)rate.?limit|429|too many", comb) else 8) * a)
        return {
            "ok": False,
            "text": "",
            "json": None,
            "judge": f"codex:{CODEX_MODEL}",
            "wall_s": round(time.time() - t0, 1),
            "error": last,
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _flash_urls() -> List[str]:
    primary = _effective_flash_url()
    fallback = _effective_flash_fallback_url()
    urls: List[str] = [primary] if primary else []
    if fallback and fallback not in urls:
        urls.append(fallback)
    return urls


def _openai_available(urls: Sequence[str], model: str, timeout: int = 5) -> bool:
    headers: Dict[str, str] = {}
    api_key = _effective_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    for base in urls:
        req = urllib.request.Request(base.rstrip("/") + "/models", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if model in r.read().decode():
                    return True
        except Exception as exc:
            _ = exc
            continue
    return False


def flashnext_available(timeout: int = 5) -> bool:
    return _openai_available(_flash_urls(), _effective_flash_model(), timeout=timeout)


def qwen4_available(timeout: int = 5) -> bool:
    return _openai_available([_effective_qwen4_url()], _effective_qwen4_model(), timeout=timeout)


def _openai_chat(
    urls: Sequence[str],
    model: str,
    judge_prefix: str,
    prompt: str,
    *,
    max_tokens: int = 12000,
    timeout_s: int = 900,
    temperature: float = 0.2,
    retries: int = 8,
) -> Dict[str, Any]:
    t0 = time.time()
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": temperature,
    }).encode()
    headers = {"Content-Type": "application/json"}
    api_key = _effective_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    last_err: Optional[str] = None
    for base in urls:
        req = urllib.request.Request(
            base.rstrip("/") + "/chat/completions",
            data=body,
            headers=headers,
        )
        try:
            js = None
            for attempt in range(retries):
                try:
                    with urllib.request.urlopen(req, timeout=timeout_s) as r:
                        js = json.loads(r.read().decode())
                    break
                except urllib.error.HTTPError as he:
                    if he.code in (502, 503, 504) and attempt < retries - 1:
                        time.sleep(min(30 * (attempt + 1), 180))
                        continue
                    raise
            msg = js["choices"][0]["message"]
            # Explicitly ignore `reasoning_content`; strip any inline `<think>...</think>` from `content`.
            raw_content = msg.get("content") or ""
            txt = strip_think(raw_content)
            if not txt:
                return {
                    "ok": False,
                    "text": "",
                    "json": None,
                    "judge": f"{judge_prefix}:{model}",
                    "wall_s": round(time.time() - t0, 1),
                    "error": f"empty content (finish={js['choices'][0].get('finish_reason')})",
                }
            return {
                "ok": True,
                "text": txt,
                "json": parse_json(txt),
                "judge": f"{judge_prefix}:{model}",
                "wall_s": round(time.time() - t0, 1),
                "error": None,
            }
        except Exception as e:
            last_err = repr(e)[:300]
            continue
    return {
        "ok": False,
        "text": "",
        "json": None,
        "judge": f"{judge_prefix}:{model}",
        "wall_s": round(time.time() - t0, 1),
        "error": last_err or "no endpoint urls configured",
    }


def flashnext(prompt: str, max_tokens: int = 12000, timeout_s: int = 900, temperature: float = 0.2) -> Dict[str, Any]:
    return _openai_chat(
        _flash_urls(),
        _effective_flash_model(),
        "flashnext",
        prompt,
        max_tokens=max_tokens,
        timeout_s=timeout_s,
        temperature=temperature,
    )


def qwen4(prompt: str, max_tokens: int = 12000, timeout_s: int = 900, temperature: float = 0.2) -> Dict[str, Any]:
    return _openai_chat(
        [_effective_qwen4_url()],
        _effective_qwen4_model(),
        "qwen4",
        prompt,
        max_tokens=max_tokens,
        timeout_s=timeout_s,
        temperature=temperature,
    )


def _extract_verdict(res: Optional[Dict[str, Any]]) -> Optional[str]:
    if not res or not res.get("ok"):
        return None
    js = res.get("json")
    if isinstance(js, dict):
        v = js.get("verdict") or js.get("reply_verdict")
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def dual_local(
    prompt: str,
    *,
    qwen4_prompt: Optional[str] = None,
    flashnext_prompt: Optional[str] = None,
    max_tokens: int = 12000,
    timeout_s: int = 900,
    temperature: float = 0.2,
) -> Dict[str, Any]:
    """Query BOTH `qwen4` (primary mechanism decomposer & judge) and `flashnext`
    (independent cross-judge). Sets `needs_human_review: True` if verdicts disagree
    or either judge fails to produce a parseable verdict.
    """
    t0 = time.time()
    q_res = qwen4(qwen4_prompt or prompt, max_tokens=max_tokens, timeout_s=timeout_s, temperature=temperature)
    f_res = flashnext(flashnext_prompt or prompt, max_tokens=max_tokens, timeout_s=timeout_s, temperature=temperature)

    v_q = _extract_verdict(q_res)
    v_f = _extract_verdict(f_res)

    both_verdicts = bool(v_q and v_f)
    agree = both_verdicts and (v_q.upper() == v_f.upper())
    needs_human_review = not agree

    errors = []
    if not q_res.get("ok"):
        errors.append(f"qwen4={q_res.get('error')}")
    if not f_res.get("ok"):
        errors.append(f"flashnext={f_res.get('error')}")

    return {
        "ok": bool(q_res.get("ok") and f_res.get("ok")),
        "text": q_res.get("text") or f_res.get("text") or "",
        "json": q_res.get("json") or f_res.get("json"),
        "judge": f"dual_local({q_res.get('judge')}+{f_res.get('judge')})",
        "wall_s": round(time.time() - t0, 1),
        "error": "; ".join(errors) if errors else None,
        "qwen4": q_res,
        "flashnext": f_res,
        "qwen4_verdict": v_q,
        "flashnext_verdict": v_f,
        "agree": agree,
        "needs_human_review": needs_human_review,
    }


JUDGES = {"codex": codex, "flashnext": flashnext, "qwen4": qwen4, "local": qwen4, "dual_local": dual_local}


def run_judge(name: Optional[str], prompt: str, **kw) -> Optional[Dict[str, Any]]:
    if not name or name == "none":
        return None
    fn = JUDGES.get(name)
    if fn is None:
        raise ValueError(
            f"unknown judge {name!r}; choose codex, local, flashnext, qwen4, dual_local or none"
        )
    return fn(prompt, **kw)
