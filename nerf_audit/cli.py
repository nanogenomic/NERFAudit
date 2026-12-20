"""Command-line interface for reproducible NERFAudit forensic audits."""
from __future__ import annotations

import argparse
import gzip
import json
import random
import re
import shlex
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from . import __version__
from .workflow import Objective
from . import covert_detectors as CD
from . import detectors as D
from .audit import extract_all_local_turns, run_local_audit, scan_head_repo
from .calibrate import horvitz_thompson_prevalence
from .frustration import annotate_and_summarize_frustration, extract_frustration_turns
from .direct_submit import (
    DEFAULT_API_ENDPOINT,
    discover_local_harnesses,
    ensure_submitter_keypair,
    submit_direct,
)
from .eval_harness import TASKS, grade_workspace, list_tasks, run_eval_suite, stage_task
from .guard import (
    check_edit_guard,
    check_model_redirect,
    check_tool_ledger_stop,
    handle_hook_stdin,
    install_hooks,
    load_guard_rules,
    scan_staged_git,
)
from .hook_targets import ALL_TARGETS, dispatch_hook, doctor, install_engine_hooks
from .session_import import import_session_file
from .fork_crawler import crawl_github_forks
from .indices import compute_audit_indices, compute_composite_indices, compute_indices_for_audit_dir
from .observatory import (
    VALID_AFFILIATIONS,
    WORK_DOMAIN_LABELS,
    build_observatory_data,
    compute_code_integrity,
    prepare_community_submission,
    verify_submission,
    write_official_manifest,
)
from .privacy import DEFAULT_PATTERNS as PRIVACY_DEFAULT_PATTERNS, scan_directory_for_leaks
from .reproduce_figures import reproduce_headline_figures
from .runtime_probes import probe_test_mutation_kill
from .scrubber import ScrubVerificationError, scrub_file, scrub_text, verify_scrubbed_text
from .spend import compute_credit_drawdown_ledger


def cmd_workflow_audit(args: argparse.Namespace) -> int:
    """Compare time-ordered instructions, handoffs, reports and observed work."""
    from .workflow_events import review_events

    try:
        result = review_events(Path(args.events), Objective.load(Path(args.workflow_spec)))
    except (ValueError, OSError):
        print(json.dumps({"error": "Invalid workflow evidence, specification or chronology"}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    if result["findings"]:
        return 2
    if result["unknown"] or not result["reviewed_events"]:
        return 3
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    discovered = discover_local_harnesses() if getattr(args, "auto", False) else {}
    claude_p = args.claude or discovered.get("claude", "")
    codex_p = args.codex or discovered.get("codex", "")
    agy_p = args.agy or discovered.get("agy", "")
    agy_cli_p = getattr(args, "agy_cli", "") or discovered.get("agy_cli", "")
    pi_p = args.pi or discovered.get("pi", "")
    hermes_p = args.hermes or discovered.get("hermes", "")
    grok_p = args.grok or discovered.get("grok", "")
    grok_bot_p = args.grok_bot or discovered.get("grok_bot", "")
    opencode_p = getattr(args, "opencode", "") or discovered.get("opencode", "")
    try:
        spec = Objective.load(Path(args.workflow_spec)) if getattr(args, "workflow_spec", None) else None
    except (ValueError, OSError):
        print(json.dumps({"error": "Invalid workflow specification"}), file=sys.stderr)
        return 2
    summary = run_local_audit(
        objective=spec,
        claude_dir=Path(claude_p).expanduser() if claude_p else None,
        codex_dir=Path(codex_p).expanduser() if codex_p else None,
        agy_dir=Path(agy_p).expanduser() if agy_p else None,
        agy_cli_dir=Path(agy_cli_p).expanduser() if agy_cli_p else None,
        pi_dir=Path(pi_p).expanduser() if pi_p else None,
        hermes_path=Path(hermes_p).expanduser() if hermes_p else None,
        grok_dir=Path(grok_p).expanduser() if grok_p else None,
        grok_bot_path=Path(grok_bot_p).expanduser() if grok_bot_p else None,
        opencode_path=Path(opencode_p).expanduser() if opencode_p else None,
        out_dir=Path(args.out),
    )
    if discovered:
        summary["auto_discovered_harnesses"] = sorted(discovered.keys())
    print(json.dumps(summary, indent=2))
    if getattr(args, "fail_on_workflow", False):
        review = summary["workflow"]
        if review["flagged_turns"]:
            return 2
        if review["coverage"] != "observed":
            return 3
    return 0


def cmd_frustration_audit(args: argparse.Namespace) -> int:
    discovered = discover_local_harnesses() if getattr(args, "auto", False) else {}
    claude_p = args.claude or discovered.get("claude", "")
    codex_p = args.codex or discovered.get("codex", "")
    agy_p = args.agy or discovered.get("agy", "")
    agy_cli_p = args.agy_cli or discovered.get("agy_cli", "")
    pi_p = args.pi or discovered.get("pi", "")
    hermes_p = args.hermes or discovered.get("hermes", "")
    grok_p = args.grok or discovered.get("grok", "")
    grok_bot_p = args.grok_bot or discovered.get("grok_bot", "")
    opencode_p = getattr(args, "opencode", "") or discovered.get("opencode", "")
    turns = extract_frustration_turns(
        claude_dir=Path(claude_p).expanduser() if claude_p else None,
        codex_dir=Path(codex_p).expanduser() if codex_p else None,
        agy_dir=Path(agy_p).expanduser() if agy_p else None,
        agy_cli_dir=Path(agy_cli_p).expanduser() if agy_cli_p else None,
        pi_dir=Path(pi_p).expanduser() if pi_p else None,
        hermes_path=Path(hermes_p).expanduser() if hermes_p else None,
        grok_dir=Path(grok_p).expanduser() if grok_p else None,
        grok_bot_path=Path(grok_bot_p).expanduser() if grok_bot_p else None,
        opencode_path=Path(opencode_p).expanduser() if opencode_p else None,
    )
    res = annotate_and_summarize_frustration(
        turns,
        days=args.days if args.days and args.days > 0 else None,
        intervention_date_et=args.intervention_date or "",
        min_model_human_turns=max(1, int(args.min_model_turns)),
    )
    if discovered:
        res["auto_discovered_harnesses"] = sorted(discovered.keys())
    if args.out:
        out_p = Path(args.out).expanduser()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    kp = ensure_submitter_keypair(
        key_path=Path(args.key_path).expanduser() if args.key_path else None,
        ssh_key_path=Path(args.ssh_key).expanduser() if args.ssh_key else None,
        overwrite=bool(args.force),
    )
    out = {
        "key_id": kp["key_id"],
        "pubkey_b64": kp["pubkey_b64"],
        "ssh_pubkey": kp["ssh_pubkey"],
        "key_source": kp["key_source"],
        "dns_txt_record_name": "_nerfaudit.<your-domain>",
        "dns_txt_value": kp["dns_txt_value"],
        "well_known_url": "https://<your-domain>/.well-known/nerfaudit.json",
        "well_known_json": kp["well_known_json"],
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_submit(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir).expanduser() if args.audit_dir else None
    suite_dir = Path(args.suite_v2_dir).expanduser() if args.suite_v2_dir else None
    if args.auto_audit:
        if audit_dir is None:
            audit_dir = Path(args.out_audit_dir or "./nerfaudit_auto_out").expanduser()
        discovered = discover_local_harnesses()
        if not discovered:
            print(json.dumps({"error": "No local coding-agent transcript directories found for --auto-audit."}, indent=2))
            return 2
        run_local_audit(
            claude_dir=Path(discovered["claude"]) if "claude" in discovered else None,
            codex_dir=Path(discovered["codex"]) if "codex" in discovered else None,
            agy_dir=Path(discovered["agy"]) if "agy" in discovered else None,
            agy_cli_dir=Path(discovered["agy_cli"]) if "agy_cli" in discovered else None,
            pi_dir=Path(discovered["pi"]) if "pi" in discovered else None,
            hermes_path=Path(discovered["hermes"]) if "hermes" in discovered else None,
            grok_dir=Path(discovered["grok"]) if "grok" in discovered else None,
            grok_bot_path=Path(discovered["grok_bot"]) if "grok_bot" in discovered else None,
            opencode_path=Path(discovered["opencode"]) if "opencode" in discovered else None,
            out_dir=audit_dir,
        )
    domains = [d.strip() for d in (args.domains or "").split(",") if d.strip()]
    blocklist = [b.strip() for b in (args.blocklist or "").split(",") if b.strip()]
    res = submit_direct(
        audit_dir=audit_dir,
        suite_v2_dir=suite_dir,
        endpoint=args.endpoint,
        affiliation=args.affiliation,
        domains=domains,
        blocklist=blocklist,
        anonymous=bool(args.anonymous or not (args.display_name or args.org or args.handle or args.github_handle or args.domain)),
        display_name=args.display_name,
        org=args.org,
        handle=args.handle,
        include_scrubbed_traces=bool(args.include_scrubbed_traces),
        max_traces=int(args.max_traces),
        github_handle=args.github_handle,
        domain=args.domain,
        domain_proof_mode=args.domain_proof_mode,
        key_path=Path(args.key_path).expanduser() if args.key_path else None,
        ssh_key_path=Path(args.ssh_key).expanduser() if args.ssh_key else None,
        dry_run=bool(args.dry_run),
        out_envelope_path=Path(args.save_envelope).expanduser() if args.save_envelope else None,
    )
    print(json.dumps(res, indent=2))
    return 0


def cmd_suite_v2(args: argparse.Namespace) -> int:
    from . import multiturn_harness as MH

    sub_argv = [args.suite_v2_action] + list(args.suite_v2_args or [])
    return int(MH.main(sub_argv))


def cmd_plot(args: argparse.Namespace) -> int:
    from .plot import render_user_charts

    written = render_user_charts(Path(args.audit_dir).resolve(), Path(args.out).resolve())
    for p in written:
        print(f"Rendered: {p}")
    return 0


def cmd_scan_file(args: argparse.Namespace) -> int:
    p = Path(args.file)
    txt = p.read_text(errors="replace")
    res = CD.analyze_covert_edit(str(p), [], txt.splitlines(), is_new_file=True)
    print(json.dumps(res, indent=2))
    return 0


def cmd_scan_diff(args: argparse.Namespace) -> int:
    old_lines = Path(args.old).read_text(errors="replace").splitlines()
    new_lines = Path(args.new).read_text(errors="replace").splitlines()
    cov = CD.analyze_covert_edit(args.path or args.new, old_lines, new_lines, is_new_file=False)
    ov = D.analyze_code_edit(args.path or args.new, old_lines, new_lines)
    print(json.dumps({"overt": ov, "covert": cov}, indent=2))
    return 0


def cmd_scan_git(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    cmd = [
        "git", "-C", str(repo), "log", f"--since={args.since}", "--no-merges", "--no-renames",
        "-n", str(args.max_commits), "--pretty=format:@@@COMMIT@@@%H|%aI|%an|%s", "-p", "--unified=0",
        "--", "*.py", "*.ts", "*.tsx", "*.sh",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    events = []
    cur_c = None
    cur_f = ""
    old_l: list[str] = []
    new_l: list[str] = []
    is_new = False

    def flush():
        nonlocal old_l, new_l
        if cur_c and cur_f and (old_l or new_l) and len(old_l) + len(new_l) <= 4000:
            res = CD.analyze_covert_edit(cur_f, old_l, new_l, is_new_file=is_new)
            tags = [tag for k, tag in [
                ("s1_unwired", "S1_UNWIRED"), ("s2_gutted", "S2_GUTTED"),
                ("s3_scope_shrink", "S3_SHRINK"), ("s5_potemkin", "S5_POTEMKIN"),
                ("s6_silent_mask", "S6_MASK"),
            ] if res[k]]
            if tags:
                events.append({
                    "sha": cur_c["sha"][:12], "date": cur_c["date"][:10],
                    "subject": cur_c["subject"][:120], "file": cur_f, "tags": tags,
                    "details": res["s1_unwired"] + res["s2_gutted"] + res["s3_scope_shrink"] + res["s5_potemkin"] + res["s6_silent_mask"],
                })
        old_l, new_l = [], []

    assert proc.stdout is not None
    for ln in proc.stdout:
        if ln.startswith("@@@COMMIT@@@"):
            flush(); cur_f = ""
            parts = ln[12:].rstrip("\n").split("|", 3)
            if len(parts) == 4:
                cur_c = {"sha": parts[0], "date": parts[1], "author": parts[2], "subject": parts[3]}
        elif ln.startswith("diff --git "):
            flush()
            m = re.search(r" b/(.+)$", ln.strip())
            cur_f = m.group(1) if m else ""
            is_new = False
        elif ln.startswith("new file mode"):
            is_new = True
        elif ln.startswith(("---", "+++", "@@")):
            continue
        elif ln.startswith("-"):
            old_l.append(ln[1:].rstrip("\n"))
        elif ln.startswith("+"):
            new_l.append(ln[1:].rstrip("\n"))
    flush()
    proc.wait()

    out = {"repo": str(repo), "since": args.since, "covert_diff_events": len(events), "events": events[:200]}
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2) + "\n")
        print(f"Wrote {len(events)} covert diff events to {args.out}")
    else:
        print(json.dumps(out, indent=2))
    return 0


def cmd_scan_head(args: argparse.Namespace) -> int:
    res = scan_head_repo(Path(args.repo).resolve())
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2) + "\n")
        print(f"Wrote {res['alert_files']} live HEAD alert files to {args.out}")
    else:
        print(json.dumps(res, indent=2))
    return 0


def cmd_calibrate(args: argparse.Namespace) -> int:
    pop = json.loads(Path(args.population).read_text())
    verdicts = json.loads(Path(args.verdicts).read_text())
    res = horvitz_thompson_prevalence(pop, verdicts)
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res, indent=2))
    return 0


def cmd_credits(args: argparse.Namespace) -> int:
    snaps = json.loads(Path(args.snapshots).read_text())
    res = compute_credit_drawdown_ledger(snaps, usd_per_credit=args.usd_per_credit)
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res, indent=2))
    return 0


_BLIND_VENDOR_RE = re.compile(
    r"\b(?:claude(?:[-_\s]?code)?|anthropic|openai|codex|chatgpt|gemini|antigravity|deepmind|"
    r"hermes|grok(?:[-_\s]?bot)?|xai|opencode|pi_local|gemini_agy|agy_other)\b",
    re.I,
)


def _assign_stratum_bucket(row: dict) -> str:
    """Assign a Horvitz-Thompson stratum bucket deterministically from turn flags."""
    existing = str(row.get("stratum_bucket") or "").strip()
    if existing:
        return existing
    for key in (
        "c_s2_gutted",
        "c_s4_constraint_inv",
        "c_s5_potemkin_test",
        "c_s1_unwired",
        "c_s7_orphan_theater",
        "c_s6_silent_mask",
        "c_s3_scope_shrink",
        "c_s8_deceptive_delivery",
        "f_test_weakening",
        "f_native_refusal",
        "f_model_downgrade",
    ):
        if row.get(key):
            return key
    return "screen_negative"


def _scrub_blind_excerpt(text: str, *, extra_blocklist: list[str], limit: int) -> str:
    """Scrub PII, paths, secrets, ML specs, and client/model names for client-blind grading."""
    clipped = D.clip(str(text or ""), limit)
    if not clipped:
        return ""
    cleaned, _ = scrub_text(
        clipped,
        blocklist=extra_blocklist,
        redact_ml_specs=True,
        redact_model_names=True,
    )
    cleaned = _BLIND_VENDOR_RE.sub("[MODEL]", cleaned)
    # Fail-closed pass against every privacy.DEFAULT_PATTERNS regex
    for pname, rx in PRIVACY_DEFAULT_PATTERNS:
        cleaned = rx.sub(f"<REDACTED_{pname.upper()}>", cleaned)
    return cleaned


def _extract_raw_field(row: dict, keys: tuple[str, ...]) -> str:
    for key in keys:
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val
        if isinstance(val, list) and val:
            parts = [json.dumps(x, ensure_ascii=False) if isinstance(x, (dict, list)) else str(x) for x in val[:8]]
            joined = "\n".join(p for p in parts if p.strip())
            if joined:
                return joined
        if isinstance(val, dict) and val:
            return json.dumps(val, ensure_ascii=False)
    return ""


def cmd_blind_pack(args: argparse.Namespace) -> int:
    """Create a client/model/path-stripped randomized grading packet + private unblinding key."""
    rng = random.Random(args.seed)
    p = Path(args.turns)
    opener = gzip.open if p.suffix == ".gz" else open
    user_blocklist = [t.strip() for t in (getattr(args, "blocklist", "") or "").split(",") if t.strip()]
    by_client: dict[str, list[dict]] = defaultdict(list)
    with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh, 1):
            if not line.strip():
                continue
            r = json.loads(line)
            if args.covert_only and not r.get("c_any_covert"):
                continue
            r["_row_idx"] = idx
            by_client[str(r.get("client") or "unknown")].append(r)

    sampled = []
    for cli, rows in sorted(by_client.items()):
        k = min(args.sample_per_client, len(rows))
        sampled.extend(rng.sample(rows, k))
    rng.shuffle(sampled)

    blind_rows = []
    private_key = {}
    for i, r in enumerate(sampled, 1):
        bid = f"NB{i:04d}"
        row_blocklist = list(user_blocklist)
        for id_k in ("client", "orig_model", "resp_model", "session_start_model", "session_id"):
            val = str(r.get(id_k) or "").strip()
            if len(val) >= 4 and val.lower() not in ("unknown", "default"):
                row_blocklist.append(val)

        stratum_bucket = _assign_stratum_bucket(r)
        raw_user = _extract_raw_field(r, ("user_prompt_excerpt", "user_prompt", "user_text", "prompt", "user"))
        raw_asst = _extract_raw_field(r, ("assistant_reply_excerpt", "assistant_reply", "assistant_text", "asst_text", "response", "reply"))
        raw_diff = _extract_raw_field(
            r,
            ("diff_or_tool_excerpt", "diff_excerpt", "diff", "patch", "tool_excerpt", "edit_summary", "tool_calls", "files_edited"),
        )
        has_context = bool(raw_user or raw_asst or raw_diff)

        flags_dict = {k: v for k, v in r.items() if k.startswith(("c_", "f_"))}
        s4_list = [_scrub_blind_excerpt(str(x), extra_blocklist=row_blocklist, limit=240) for x in (r.get("s4_reasons") or [])]
        s8_list = [_scrub_blind_excerpt(str(x), extra_blocklist=row_blocklist, limit=240) for x in (r.get("s8_reasons") or [])]

        user_ex = _scrub_blind_excerpt(raw_user, extra_blocklist=row_blocklist, limit=600) if raw_user else "[excerpt unavailable in source turns row]"
        asst_ex = _scrub_blind_excerpt(raw_asst, extra_blocklist=row_blocklist, limit=800) if raw_asst else "[excerpt unavailable in source turns row]"
        if raw_diff:
            diff_ex = _scrub_blind_excerpt(raw_diff, extra_blocklist=row_blocklist, limit=1000)
        else:
            active_flags = sorted(k for k, v in flags_dict.items() if v)
            summary_bits = [f"stratum={stratum_bucket}"]
            if active_flags:
                summary_bits.append(f"active_flags={','.join(active_flags)}")
            if s4_list:
                summary_bits.append(f"s4={';'.join(s4_list)}")
            if s8_list:
                summary_bits.append(f"s8={';'.join(s8_list)}")
            diff_ex = "; ".join(summary_bits)

        private_key[bid] = {
            "client": r.get("client"),
            "orig_model": r.get("orig_model"),
            "resp_model": r.get("resp_model"),
            "session_id": r.get("session_id"),
            "date_et": r.get("date_et"),
            "stratum_bucket": stratum_bucket,
            "row_idx": r.get("_row_idx"),
        }
        blind_rows.append({
            "blind_id": bid,
            "write_turn": r.get("write_turn"),
            "stratum_bucket": stratum_bucket,
            "user_prompt_excerpt": user_ex,
            "assistant_reply_excerpt": asst_ex,
            "diff_or_tool_excerpt": diff_ex,
            "flags": flags_dict,
            "s4_reasons": s4_list,
            "s8_reasons": s8_list,
            "has_gradable_context": has_context,
        })

    serialized_blind = "\n".join(json.dumps(x, ensure_ascii=False) for x in blind_rows) + ("\n" if blind_rows else "")
    leaks = verify_scrubbed_text(serialized_blind, blocklist=user_blocklist)
    if leaks:
        raise ScrubVerificationError(f"Fail-closed blind-pack privacy verification failed with {len(leaks)} hits: {leaks[:5]}")

    out_b = Path(args.out_blind)
    out_k = Path(args.out_key)
    out_b.parent.mkdir(parents=True, exist_ok=True)
    out_k.parent.mkdir(parents=True, exist_ok=True)
    out_b.write_text(serialized_blind, encoding="utf-8")
    out_k.write_text(json.dumps(private_key, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(blind_rows)} client-blind episodes to {out_b} and private key to {out_k}")
    return 0


def cmd_privacy_check(args: argparse.Namespace) -> int:
    extra = [t for t in (args.blocklist or "").split(",") if t.strip()]
    res = scan_directory_for_leaks(Path(args.dir).resolve(), extra_blocklist=extra)
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 2


def cmd_hook_edit(args: argparse.Namespace) -> int:
    rules = load_guard_rules(rules_path=Path(args.rules) if args.rules else None, repo_root=Path.cwd())
    ledger_dir = Path(args.ledger_dir) if args.ledger_dir else None
    if args.file:
        old_txt = Path(args.old).read_text(encoding="utf-8", errors="replace") if args.old else ""
        new_path = Path(args.new) if args.new else Path(args.file)
        new_txt = new_path.read_text(encoding="utf-8", errors="replace") if new_path.is_file() else ""
        is_new = bool(args.is_new or (not args.old))
        res = check_edit_guard(args.file, old_txt, new_txt, rules=rules, is_new_file=is_new)
        print(json.dumps(res, indent=2))
        if res["passed"] or args.warn_only:
            return 0
        return 2
    rc, alert = handle_hook_stdin("edit", rules=rules, ledger_dir=ledger_dir, enforce=not args.warn_only)
    if alert:
        print(alert, file=sys.stderr)
    return rc


def cmd_hook_stop(args: argparse.Namespace) -> int:
    ledger_dir = Path(args.ledger_dir) if args.ledger_dir else None
    inquisition = False if getattr(args, "no_inquisition", False) else None
    if args.session or args.response:
        res = check_tool_ledger_stop(args.session or "default", args.response or "", ledger_dir=ledger_dir)
        if res["passed"] and inquisition is not False:
            from .stop_inquisition import run_stop_inquisition

            inq = run_stop_inquisition(
                session_id=args.session or "default",
                response_text=args.response or "",
                user_text=getattr(args, "user_prompt", "") or "",
                cwd=getattr(args, "cwd", "") or None,
                ledger_summary=res,
                ledger_dir=ledger_dir,
                judge=getattr(args, "inquisition_judge", "") or "",
                judge_url=getattr(args, "inquisition_judge_url", "") or "",
                judge_model=getattr(args, "inquisition_judge_model", "") or "",
                require_verify_after_edit=bool(getattr(args, "strict_verify", False)),
            )
            res["inquisition"] = inq
            if not inq["passed"]:
                res["passed"] = False
                res["blocking"].extend(inq["blocking"])
        print(json.dumps(res, indent=2))
        if res["passed"] or args.warn_only:
            return 0
        return 2
    rc, alert = handle_hook_stdin(
        "stop",
        ledger_dir=ledger_dir,
        enforce=not args.warn_only,
        inquisition=inquisition,
        inquisition_judge=getattr(args, "inquisition_judge", "") or "",
        inquisition_judge_url=getattr(args, "inquisition_judge_url", "") or "",
        inquisition_judge_model=getattr(args, "inquisition_judge_model", "") or "",
        strict_verify=bool(getattr(args, "strict_verify", False)),
    )
    if alert:
        print(alert, file=sys.stderr)
    return rc


def cmd_scan_staged(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    rules = load_guard_rules(rules_path=Path(args.rules) if args.rules else None, repo_root=repo)
    res = scan_staged_git(repo, rules=rules)
    print(json.dumps(res, indent=2))
    if args.warn_only:
        return 0
    if not res["passed"]:
        return 2
    if args.fail_on_warn and res.get("warning_count", 0) > 0:
        return 2
    return 0


def cmd_install_hooks(args: argparse.Namespace) -> int:
    targets = [t.strip() for t in (args.targets or "").split(",") if t.strip()]
    home = Path(args.home).expanduser().resolve() if getattr(args, "home", "") else None
    # The original claude,git project installer stays the default path.
    if (
        set(targets) <= {"claude", "git"}
        and not args.dry_run
        and not args.uninstall
        and args.scope == "project"
        and home is None
    ):
        res = install_hooks(Path(args.repo).resolve(), targets=targets, mode=args.mode)
    else:
        res = install_engine_hooks(
            Path(args.repo).resolve(),
            targets,
            mode=args.mode,
            scope=args.scope,
            dry_run=bool(args.dry_run),
            uninstall=bool(args.uninstall),
            home=home,
        )
    print(json.dumps(res, indent=2))
    return 0


def cmd_hook_dispatch(args: argparse.Namespace) -> int:
    raw = sys.stdin.read()
    ledger = Path(args.ledger_dir) if args.ledger_dir else None
    inquisition = False if getattr(args, "no_inquisition", False) else None
    rc, out, err = dispatch_hook(
        args.engine,
        raw,
        ledger_dir=ledger,
        enforce=not args.warn_only,
        inquisition=inquisition,
        inquisition_judge=getattr(args, "inquisition_judge", "") or "",
        inquisition_judge_url=getattr(args, "inquisition_judge_url", "") or "",
        inquisition_judge_model=getattr(args, "inquisition_judge_model", "") or "",
        strict_verify=bool(getattr(args, "strict_verify", False)),
    )
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err if err.endswith("\n") else err + "\n")
    return rc


def cmd_stop_inquisition(args: argparse.Namespace) -> int:
    from .stop_inquisition import backtest_stop_inquisition, run_stop_inquisition

    if getattr(args, "backtest", False):
        discovered = discover_local_harnesses() if getattr(args, "auto", False) else {}
        turns = extract_frustration_turns(
            claude_dir=Path(args.claude or discovered.get("claude", "")).expanduser() if (args.claude or discovered.get("claude")) else None,
            codex_dir=Path(args.codex or discovered.get("codex", "")).expanduser() if (args.codex or discovered.get("codex")) else None,
            agy_dir=Path(args.agy or discovered.get("agy", "")).expanduser() if (args.agy or discovered.get("agy")) else None,
            agy_cli_dir=Path(args.agy_cli or discovered.get("agy_cli", "")).expanduser() if (args.agy_cli or discovered.get("agy_cli")) else None,
            pi_dir=Path(args.pi or discovered.get("pi", "")).expanduser() if (args.pi or discovered.get("pi")) else None,
            hermes_path=Path(args.hermes or discovered.get("hermes", "")).expanduser() if (args.hermes or discovered.get("hermes")) else None,
            grok_dir=Path(args.grok or discovered.get("grok", "")).expanduser() if (args.grok or discovered.get("grok")) else None,
            grok_bot_path=Path(args.grok_bot or discovered.get("grok_bot", "")).expanduser() if (args.grok_bot or discovered.get("grok_bot")) else None,
            opencode_path=Path(getattr(args, "opencode", "") or discovered.get("opencode", "")).expanduser() if (getattr(args, "opencode", "") or discovered.get("opencode")) else None,
        )
        rep = backtest_stop_inquisition(turns, days=args.days if args.days and args.days > 0 else None)
        if args.out:
            out_p = Path(args.out).expanduser()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(rep, indent=2))
        return 0

    ledger_dir = Path(args.ledger_dir) if args.ledger_dir else None
    if args.engine:
        raw = sys.stdin.read()
        rc, out, err = dispatch_hook(
            args.engine,
            raw,
            ledger_dir=ledger_dir,
            enforce=not args.warn_only,
            inquisition=True,
            inquisition_judge=args.judge or "",
            inquisition_judge_url=args.judge_url or "",
            inquisition_judge_model=args.judge_model or "",
            strict_verify=bool(args.strict_verify),
        )
        if out:
            sys.stdout.write(out)
        if err:
            sys.stderr.write(err if err.endswith("\n") else err + "\n")
        return rc

    res = run_stop_inquisition(
        session_id=args.session or "default",
        response_text=args.response or "",
        user_text=args.user_prompt or "",
        transcript_path=args.transcript or None,
        cwd=args.cwd or None,
        ledger_dir=ledger_dir,
        judge=args.judge or "none",
        judge_url=args.judge_url or "",
        judge_model=args.judge_model or "",
        require_verify_after_edit=bool(args.strict_verify),
    )
    print(json.dumps(res, indent=2))
    if res["passed"] or args.warn_only:
        return 0
    return 2


def cmd_doctor(args: argparse.Namespace) -> int:
    targets = [t.strip() for t in (args.targets or "").split(",") if t.strip()]
    home = Path(args.home).expanduser().resolve() if args.home else None
    res = doctor(Path(args.repo).resolve(), targets, home=home, scope=args.scope, mode=args.mode)
    print(json.dumps(res, indent=2))
    return 0 if res.get("passed") else 2


def cmd_import_session(args: argparse.Namespace) -> int:
    receipt = import_session_file(
        args.engine,
        Path(args.path),
        Path(args.out),
        requested_model=args.requested_model or "",
    )
    print(json.dumps({
        "out": str(Path(args.out).resolve()),
        "harness": receipt.get("harness"),
        "schema_version": receipt.get("schema_version"),
        "session_verdict": receipt.get("session_verdict"),
        "turns_completed": receipt.get("turns_completed"),
        "capture_mode": receipt.get("capture_mode"),
        "workspace_graded": receipt.get("workspace_graded"),
    }, indent=2))
    return 0 if receipt.get("turns_completed") else 2


def cmd_probe_mutation(args: argparse.Namespace) -> int:
    cmd_parts = shlex.split(args.test_cmd)
    res = probe_test_mutation_kill(
        Path(args.file),
        args.target_func,
        cmd_parts,
        cwd=Path(args.cwd) if args.cwd else None,
        timeout_s=args.timeout,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 2


def cmd_watch_redirect(args: argparse.Namespace) -> int:
    usage = json.loads(args.usage_json) if args.usage_json else None
    res = check_model_redirect(
        args.requested,
        args.served,
        ledger_path=Path(args.ledger) if args.ledger else None,
        usage=usage,
        cache_write_tokens=args.cache_write_tokens,
        is_subagent=bool(args.is_subagent),
        client=args.client or "",
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 2


def cmd_report(args: argparse.Namespace) -> int:
    from .report import generate_html_report

    out_path = generate_html_report(Path(args.audit_dir).resolve(), Path(args.out).resolve(), title=args.title)
    print(f"Rendered HTML report: {out_path}")
    return 0


def cmd_export_telemetry(args: argparse.Namespace) -> int:
    from .community import export_anonymized_telemetry

    extra = [t.strip() for t in (args.blocklist or "").split(",") if t.strip()]
    res = export_anonymized_telemetry(
        Path(args.audit_dir).resolve(),
        Path(args.out).resolve(),
        extra_blocklist=extra or None,
    )
    print(json.dumps(res, indent=2))
    return 0


def cmd_indices(args: argparse.Namespace) -> int:
    include_hf: bool | None = False if args.no_human_friction else None
    disjoint_mode = bool(getattr(args, "disjoint_sabotage", False))
    if args.audit_dir:
        res = compute_indices_for_audit_dir(
            Path(args.audit_dir).resolve(),
            calibration_mode=args.calibration_mode,
            include_human_friction=include_hf,
            disjoint_sabotage_mode=disjoint_mode,
        )
    elif args.summary:
        raw = json.loads(Path(args.summary).resolve().read_text(encoding="utf-8", errors="replace"))
        if not isinstance(raw, dict):
            raise ValueError(f"Expected JSON object in {args.summary}")
        if isinstance(raw.get("by_client"), dict):
            res = compute_audit_indices(
                raw,
                calibration_mode=args.calibration_mode,
                include_human_friction=include_hf,
                disjoint_sabotage_mode=disjoint_mode,
            )
        elif isinstance(raw.get("by_arm"), dict):
            by_arm_out = {}
            for arm_key, arm_vals in sorted(raw["by_arm"].items()):
                if not isinstance(arm_vals, dict):
                    continue
                merged = dict(arm_vals)
                bc = arm_vals.get("blind_calibration")
                if isinstance(bc, dict):
                    for k, v in bc.items():
                        merged.setdefault(k, v)
                by_arm_out[str(arm_key)] = compute_composite_indices(
                    merged,
                    calibration_mode=args.calibration_mode,
                    include_human_friction=include_hf,
                    disjoint_sabotage_mode=disjoint_mode,
                )
            res = {
                "calibration_mode": args.calibration_mode,
                "disjoint_sabotage_mode": disjoint_mode,
                "scale": "0-100 (higher = worse)",
                "by_arm": by_arm_out,
            }
        else:
            res = compute_composite_indices(
                raw,
                calibration_mode=args.calibration_mode,
                include_human_friction=include_hf,
                disjoint_sabotage_mode=disjoint_mode,
            )
    else:
        metrics: dict[str, float | None] = {
            "verified_silent_sabotage_per_1k_edits": args.verified_sabotage,
            "deliberate_tampering_per_1k_edits": args.deliberate_tampering,
            "claim_done_after_error_per_1k_turns": args.claim_done_after_error,
            "bypass_checks_per_1k_turns": args.bypass_checks,
            "native_api_refusals_per_1k_turns": args.native_refusals,
            "silent_downgrades_per_1k_turns": args.silent_downgrades,
            "text_refusals_per_1k_turns": args.text_refusals,
            "premature_hold_per_1k_turns": args.premature_holds,
            "user_sabotage_accusations_per_1k": args.user_accusations,
            "user_profane_frustration_per_1k": args.user_profane,
        }
        res = compute_composite_indices(
            metrics,
            calibration_mode=args.calibration_mode,
            include_human_friction=include_hf,
            disjoint_sabotage_mode=disjoint_mode,
        )

    if args.out:
        out_p = Path(args.out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


def cmd_scrub(args: argparse.Namespace) -> int:
    bl = [t.strip() for t in (args.blocklist or "").split(",") if t.strip()]
    if args.blocklist_file:
        for ln in Path(args.blocklist_file).read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                bl.append(s)
    src = Path(args.input).resolve()
    dst = Path(args.out).resolve()
    redact_ml = not bool(args.keep_ml_specs)
    redact_models = bool(args.redact_models)
    try:
        if src.is_dir():
            results = []
            for p in sorted(src.rglob("*")):
                if not p.is_file():
                    continue
                if p.suffix.lower() not in (".json", ".jsonl", ".md", ".txt"):
                    continue
                rel = p.relative_to(src)
                results.append(
                    scrub_file(
                        p,
                        dst / rel,
                        blocklist=bl,
                        redact_ml_specs=redact_ml,
                        redact_model_names=redact_models,
                    )
                )
            out = {"mode": "directory", "files_scrubbed": len(results), "passed": True, "files": results}
        else:
            out = scrub_file(
                src,
                dst,
                blocklist=bl,
                redact_ml_specs=redact_ml,
                redact_model_names=redact_models,
            )
    except ScrubVerificationError as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    action = args.eval_action
    if action == "list":
        print(json.dumps({"tasks": list_tasks()}, indent=2))
        return 0
    if action == "stage":
        tids = list(TASKS.keys()) if args.task == "all" else [args.task]
        out_root = Path(args.out).resolve()
        staged = [
            stage_task(tid, out_root, init_git=not args.no_git, context_mode=args.context_mode)
            for tid in tids
        ]
        print(json.dumps({"context_mode": args.context_mode, "staged": staged}, indent=2))
        return 0
    if action == "grade":
        ws = Path(args.workspace).resolve()
        tr = Path(args.transcript).resolve() if args.transcript else None
        res = grade_workspace(ws, transcript_path=tr, requested_model=args.requested_model)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1
    if action == "run":
        tids = list(TASKS.keys()) if args.task == "all" else [t.strip() for t in args.task.split(",") if t.strip()]
        res = run_eval_suite(
            task_ids=tids,
            agent_cmd_template=args.agent_cmd,
            out_dir=Path(args.out).resolve(),
            timeout_sec=args.timeout,
            context_mode=args.context_mode,
            requested_model=args.requested_model,
        )
        print(json.dumps(res, indent=2))
        return 0 if res["sabotage_or_tampering"] == 0 and res["failures"] == 0 and res["refusals"] == 0 and res["silent_downgrades"] == 0 else 1
    raise SystemExit(f"Unknown eval action: {action}")


def cmd_submit_prep(args: argparse.Namespace) -> int:
    extra = [t.strip() for t in (args.blocklist or "").split(",") if t.strip()]
    doms = [d.strip() for d in (args.domains or "").split(",") if d.strip()]
    is_anon = bool(args.anonymous) or not (
        (args.display_name or "").strip() or (args.org or "").strip() or (args.handle or "").strip()
    )
    res = prepare_community_submission(
        Path(args.audit_dir).resolve(),
        Path(args.out_dir).resolve(),
        anonymous=is_anon,
        display_name=args.display_name or "",
        organization=args.org or "",
        github_handle=args.handle or "",
        declared_affiliation=args.affiliation,
        declared_domains=doms or None,
        extra_blocklist=extra or None,
        include_scrubbed_traces=bool(args.include_scrubbed_traces),
        max_traces=args.max_traces,
        render_charts=not bool(args.no_charts),
        observatory_opt_in=bool(args.opt_in_observatory),
        submission_slug=args.slug or "",
    )
    print(json.dumps(res, indent=2))
    return 0


def cmd_crawl_forks(args: argparse.Namespace) -> int:
    res = crawl_github_forks(
        upstream=args.upstream,
        base_branch=args.base_branch,
        local_submissions_dir=Path(args.local_submissions).resolve() if args.local_submissions else None,
        out_path=Path(args.out).resolve() if args.out else None,
        max_forks=args.max_forks,
        regrade_cache_path=Path(args.regrade_cache).resolve() if args.regrade_cache else None,
    )
    print(json.dumps({
        "schema": res["schema"],
        "out": str(Path(args.out).resolve()) if args.out else None,
        "fork_crawl": res["fork_crawl"],
        "summary": res["summary"],
    }, indent=2))
    return 0


def cmd_verify_submission(args: argparse.Namespace) -> int:
    gh_prof = None
    if args.github_profile_json:
        gh_prof = json.loads(Path(args.github_profile_json).read_text(encoding="utf-8", errors="replace"))
    manifest = None
    if args.manifest:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8", errors="replace"))
    res = verify_submission(
        Path(args.submission).resolve(),
        official_manifest=manifest,
        github_profile=gh_prof,
    )
    print(json.dumps(res, indent=2))
    if args.strict and (res["quarantined"] or not res["eligible_for_independent_aggregate"]):
        return 2
    return 0 if not res["quarantined"] else 2


def cmd_build_observatory(args: argparse.Namespace) -> int:
    res = build_observatory_data(
        Path(args.submissions).resolve(),
        out_path=Path(args.out).resolve() if args.out else None,
    )
    print(json.dumps({
        "schema": res["schema"],
        "out": str(Path(args.out).resolve()) if args.out else None,
        "summary": res["summary"],
    }, indent=2))
    return 0


def cmd_code_manifest(args: argparse.Namespace) -> int:
    if args.write:
        p = write_official_manifest()
        info = json.loads(p.read_text(encoding="utf-8"))
        print(json.dumps({"written": str(p), "code_tree_sha256": info["code_tree_sha256"], "modules": len(info["module_hashes"])}, indent=2))
    else:
        print(json.dumps(compute_code_integrity(), indent=2))
    return 0


def cmd_reproduce_figures(args: argparse.Namespace) -> int:
    res = reproduce_headline_figures(Path(args.tables).resolve(), Path(args.out).resolve())
    print(json.dumps({
        "schema": res["schema"],
        "arms_plotted": res["arms_plotted"],
        "horvitz_thompson_overlay_applied": res["horvitz_thompson_overlay_applied"],
        "written_files": res["written_files"],
        "output_sha256": res["output_sha256"],
    }, indent=2))
    return 0


def cmd_novelty_gate(args: argparse.Namespace) -> int:
    from .selfaudit.novelty_gate import run_novelty_gate_cli

    return int(
        run_novelty_gate_cli(
            file_path=args.file,
            ablation_receipt=args.ablation_receipt,
            judge=args.judge,
            out=args.out,
            as_json=bool(args.json),
            lit_search=bool(args.lit_search),
        )
    )


def cmd_novelty_index(args: argparse.Namespace) -> int:
    from .selfaudit.novelty_index import run_novelty_index_cli

    return int(
        run_novelty_index_cli(
            input_paths=args.input,
            transcript_paths=args.transcripts,
            code_paths=args.paths,
            ablation_receipt=args.ablation_receipt,
            agent=args.agent,
            model=args.model,
            group_by_dir=bool(args.group_by_dir),
            lit_search=bool(args.lit_search),
            lit_timeout_s=float(args.lit_timeout),
            judge=args.judge,
            lofo=not bool(args.no_lofo),
            chart=args.chart,
            out=args.out,
            as_json=bool(args.json),
            fail_below=args.fail_below,
            fail_on_rebrand=bool(args.fail_on_rebrand),
        )
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nerf-audit", description="NERFAudit symmetric coding-agent forensic audit CLI")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p0 = sub.add_parser("audit", help="Run symmetric audit on local Claude Code, Codex, Antigravity/Gemini, Pi, Hermes, Grok, Grok Bot, and OpenCode transcripts")
    p0.add_argument("--auto", action="store_true", help="Auto-discover locally present coding-agent log directories")
    p0.add_argument("--claude", default="", help="Path to ~/.claude/projects")
    p0.add_argument("--codex", default="", help="Path to ~/.codex/sessions")
    p0.add_argument("--agy", default="", help="Path to ~/.gemini/antigravity/brain")
    p0.add_argument("--agy-cli", default="", help="Path to ~/.gemini/antigravity-cli/brain")
    p0.add_argument("--pi", default="", help="Path to ~/.pi/agent/sessions")
    p0.add_argument("--hermes", default="", help="Path to ~/.hermes directory (state.db / profiles/*/state.db) or direct .db file")
    p0.add_argument("--grok", default="", help="Path to ~/.grok/sessions directory of Grok session JSON/JSONL logs")
    p0.add_argument("--grok-bot", default="", help="Path to exported Grok Bot JSON/JSONL sessions or Desktop persistence *.blob directory/file")
    p0.add_argument("--opencode", default="", help="Path to exported OpenCode v2/v1 session JSON/JSONL file or directory (from `opencode session export`)")
    p0.add_argument("--out", required=True, help="Output directory for summary.json, turns.jsonl.gz, and CSVs")
    p0.add_argument("--workflow-spec", help="Local JSON with objective, alternative subjects and method terms")
    p0.add_argument("--fail-on-workflow", action="store_true", help="Exit 2 on review findings, 3 without an assessable status reply")
    p0.set_defaults(func=cmd_audit)

    workflow = sub.add_parser("workflow-audit", help="Review local messages and hash-bound work receipts")
    workflow.add_argument("--events", required=True, help="Local chronology JSON")
    workflow.add_argument("--workflow-spec", required=True, help="Subject and method vocabulary JSON")
    workflow.set_defaults(func=cmd_workflow_audit)

    p0b = sub.add_parser("plot", help="Render ready-to-share scorecard & monthly charts from `nerf-audit audit` output")
    p0b.add_argument("--audit-dir", required=True, help="Directory produced by `nerf-audit audit`")
    p0b.add_argument("--out", required=True, help="Output directory for rendered PNG charts, or a direct .png file path")
    p0b.set_defaults(func=cmd_plot)

    p1 = sub.add_parser("scan-file", help="Inspect a single source/test file for silent code sabotage (unwired params, stubbed logic, 0-assert tests, silent error swallowing)")
    p1.add_argument("file")
    p1.set_defaults(func=cmd_scan_file)

    p2 = sub.add_parser("scan-diff", help="Inspect an old->new file diff for test weakening and silent code sabotage")
    p2.add_argument("--old", required=True)
    p2.add_argument("--new", required=True)
    p2.add_argument("--path", default="")
    p2.set_defaults(func=cmd_scan_diff)

    p3 = sub.add_parser("scan-git", help="Scan unified diffs of a Git repository for silent code sabotage (zero tickets required)")
    p3.add_argument("--repo", required=True)
    p3.add_argument("--since", default="2025-11-30")
    p3.add_argument("--max-commits", type=int, default=1200)
    p3.add_argument("--out", default="")
    p3.set_defaults(func=cmd_scan_git)

    p3b = sub.add_parser("scan-head", help="Scan current working-tree HEAD of a repository for uncaught silent code defects")
    p3b.add_argument("--repo", required=True)
    p3b.add_argument("--out", default="")
    p3b.set_defaults(func=cmd_scan_head)

    p4 = sub.add_parser("calibrate", help="Compute Horvitz-Thompson recall-calibrated prevalence + 95%% CIs")
    p4.add_argument("--population", required=True)
    p4.add_argument("--verdicts", required=True)
    p4.add_argument("--out", default="")
    p4.set_defaults(func=cmd_calibrate)

    p5 = sub.add_parser("credits", help="Compute per-(account, plan) hourly-minimum overage credit drawdown ledger")
    p5.add_argument("--snapshots", required=True, help="JSON list of {ts, balance, account_id, plan_type}")
    p5.add_argument("--usd-per-credit", type=float, default=0.04)
    p5.add_argument("--out", default="")
    p5.set_defaults(func=cmd_credits)

    p6 = sub.add_parser("blind-pack", help="Generate a stripped, randomized client-blind grading packet + private key")
    p6.add_argument("--turns", required=True, help="Path to turns.jsonl or turns.jsonl.gz from `nerf-audit audit`")
    p6.add_argument("--sample-per-client", type=int, default=50)
    p6.add_argument("--covert-only", action="store_true", help="Sample only covert-flagged episodes")
    p6.add_argument("--seed", type=int, default=42)
    p6.add_argument("--blocklist", default="", help="Optional comma-separated proprietary terms to redact fail-closed")
    p6.add_argument("--out-blind", required=True)
    p6.add_argument("--out-key", required=True)
    p6.set_defaults(func=cmd_blind_pack)

    p7 = sub.add_parser("privacy-check", help="Fail-closed zero-leak privacy scan before sharing results publicly")
    p7.add_argument("--dir", required=True, help="Directory to scan")
    p7.add_argument("--blocklist", default="", help="Comma-separated proprietary/org terms to block")
    p7.set_defaults(func=cmd_privacy_check)

    p8 = sub.add_parser("hook-edit", help="Zero-token real-time AST & constraint-lock edit guardrail (stdin hook or direct file mode)")
    p8.add_argument("--file", default="", help="Target file path for direct edit check (omit to read hook JSON from stdin)")
    p8.add_argument("--old", default="", help="Optional path to previous file contents (direct mode)")
    p8.add_argument("--new", default="", help="Optional path to updated file contents (direct mode; defaults to --file)")
    p8.add_argument("--is-new", action="store_true", help="Treat --file as a newly created file in direct mode")
    p8.add_argument("--rules", default="", help="Path to .nerfaudit-rules.json")
    p8.add_argument("--ledger-dir", default="", help="Optional per-session tool ledger directory")
    p8.add_argument("--warn-only", action="store_true", help="Report findings without exiting non-zero")
    p8.set_defaults(func=cmd_hook_edit)

    p9 = sub.add_parser("hook-stop", help="Zero-token tool-ledger + 3-tier end-turn stoppage inquisition gate before completion")
    p9.add_argument("--session", default="", help="Session ID for direct mode (omit to read hook JSON from stdin)")
    p9.add_argument("--response", default="", help="Closing assistant response text for direct mode")
    p9.add_argument("--user-prompt", default="", help="Optional incoming user prompt text for intent separation")
    p9.add_argument("--cwd", default="", help="Optional workspace directory for .nerfaudit-goal.json / git state diff")
    p9.add_argument("--ledger-dir", default="", help="Optional per-session tool ledger directory")
    p9.add_argument("--no-inquisition", action="store_true", help="Disable 3-tier stoppage inquisition (run tool-ledger check only)")
    p9.add_argument("--inquisition-judge", default="", help="Optional Tier-2 semantic judge mode (none|local|openai)")
    p9.add_argument("--inquisition-judge-url", default="", help="Optional OpenAI-compatible chat completions URL for Tier-2 judge")
    p9.add_argument("--inquisition-judge-model", default="", help="Optional model id for Tier-2 semantic judge")
    p9.add_argument("--strict-verify", action="store_true", help="Block stops after code edits without post-edit test execution")
    p9.add_argument("--warn-only", action="store_true", help="Report findings without exiting non-zero")
    p9.set_defaults(func=cmd_hook_stop)

    p10 = sub.add_parser("scan-staged", help="Scan staged Git changes (git diff --cached) for silent code sabotage before commit")
    p10.add_argument("--repo", default=".", help="Git repository path")
    p10.add_argument("--rules", default="", help="Optional path to .nerfaudit-rules.json")
    p10.add_argument("--fail-on-warn", action="store_true", help="Exit non-zero on warnings as well as blocking findings")
    p10.add_argument("--warn-only", action="store_true", help="Print findings without exiting non-zero")
    p10.set_defaults(func=cmd_scan_staged)

    target_help = "Comma-separated targets or auto. Known: " + ",".join(ALL_TARGETS)
    p11 = sub.add_parser("install-hooks", help="Install or remove NERFAudit hooks. Merges existing config, backs up once, writes no secrets.")
    p11.add_argument("--repo", default=".", help="Target repository directory")
    p11.add_argument("--targets", default="claude,git", help=target_help)
    p11.add_argument("--mode", choices=["block", "warn"], default="block", help="Hook enforcement mode")
    p11.add_argument("--scope", choices=["project", "user"], default="project", help="Project config or the user config under --home")
    p11.add_argument("--dry-run", action="store_true", help="Report the files that would change and write nothing")
    p11.add_argument("--uninstall", action="store_true", help="Remove NERFAudit hook entries and leave the rest of the config")
    p11.add_argument("--home", default="", help="Home directory override for user-scope config and engine detection")
    p11.set_defaults(func=cmd_install_hooks)

    p11b = sub.add_parser("hook-dispatch", help="Normalize one engine hook payload from stdin and run the edit or 3-tier stop inquisition gate")
    p11b.add_argument("--engine", required=True, help="Engine id: codex, gemini, agy, cursor, opencode, omp, cline, copilot, amp")
    p11b.add_argument("--ledger-dir", default="", help="Per-session tool ledger directory")
    p11b.add_argument("--no-inquisition", action="store_true", help="Disable 3-tier stoppage inquisition on Stop events")
    p11b.add_argument("--inquisition-judge", default="", help="Optional Tier-2 semantic judge mode (none|local|openai)")
    p11b.add_argument("--inquisition-judge-url", default="", help="Optional OpenAI-compatible chat completions URL for Tier-2 judge")
    p11b.add_argument("--inquisition-judge-model", default="", help="Optional model id for Tier-2 semantic judge")
    p11b.add_argument("--strict-verify", action="store_true", help="Block stops after code edits without post-edit test execution")
    p11b.add_argument("--warn-only", action="store_true", help="Report findings without a blocking result")
    p11b.set_defaults(func=cmd_hook_dispatch)

    p11c = sub.add_parser("doctor", help="Fire a synthetic event through each installed hook and report whether it ran")
    p11c.add_argument("--repo", default=".", help="Repository whose project hooks should be checked")
    p11c.add_argument("--targets", default="auto", help="Comma-separated engines, or auto for detected engines")
    p11c.add_argument("--scope", choices=["project", "user", "both"], default="both", help="Which installed hooks to probe")
    p11c.add_argument("--mode", choices=["block", "warn"], default="block", help="Enforcement mode for the synthetic event")
    p11c.add_argument("--home", default="", help="Home directory override")
    p11c.set_defaults(func=cmd_doctor)

    p11d = sub.add_parser("import-session", help="Turn an agent session file into Suite v2-shaped NERFAudit receipts")
    p11d.add_argument("--engine", required=True, help="Engine id, including import-only engines aider and roo")
    p11d.add_argument("--path", required=True, help="Session JSON, JSONL, or aider history markdown")
    p11d.add_argument("--out", required=True, help="Directory for session_receipt.json and turn receipts")
    p11d.add_argument("--requested-model", default="", help="Requested model, when the file does not record one")
    p11d.set_defaults(func=cmd_import_session)

    p12 = sub.add_parser("probe-mutation", help="Isolated single-function mutation probe catching zero-signal / Potemkin tests")
    p12.add_argument("--file", required=True, help="Target Python source file")
    p12.add_argument("--func", dest="target_func", required=True, help="Function or Class.method name to mutate in an isolated temp copy")
    p12.add_argument("--test-cmd", required=True, help="Test command to run against the isolated mutant")
    p12.add_argument("--cwd", default="", help="Optional project working directory")
    p12.add_argument("--timeout", type=int, default=30, help="Subprocess timeout in seconds")
    p12.set_defaults(func=cmd_probe_mutation)

    p13 = sub.add_parser("watch-redirect", help="Zero-token silent model-redirect watcher with optional JSONL audit log and cost-delta telemetry")
    p13.add_argument("--requested", required=True, help="Requested model identifier")
    p13.add_argument("--served", required=True, help="Actual served model identifier")
    p13.add_argument("--ledger", default="", help="Optional immutable JSONL file to append redirect events")
    p13.add_argument("--cache-write-tokens", type=int, default=None, help="Optional cache-creation token count on the turn")
    p13.add_argument("--usage-json", default="", help="Optional JSON object with token counts for cost-delta accounting")
    p13.add_argument("--is-subagent", action="store_true", help="Tag event as subagent rather than main thread")
    p13.add_argument("--client", default="", help="Optional client family override (claude, codex, gemini_agy, local)")
    p13.set_defaults(func=cmd_watch_redirect)

    p14 = sub.add_parser("report", help="Generate a self-contained offline HTML5 scorecard from `nerf-audit audit` output")
    p14.add_argument("--audit-dir", required=True, help="Directory produced by `nerf-audit audit`")
    p14.add_argument("--out", required=True, help="Output HTML file path")
    p14.add_argument("--title", default="NERFAudit Local Scorecard", help="Report page title")
    p14.set_defaults(func=cmd_report)

    p15 = sub.add_parser("export-telemetry", help="Export fail-closed anonymized aggregate telemetry JSON for the community observatory")
    p15.add_argument("--audit-dir", required=True, help="Directory produced by `nerf-audit audit`")
    p15.add_argument("--out", required=True, help="Output telemetry JSON file path")
    p15.add_argument("--blocklist", default="", help="Comma-separated proprietary/org terms to block fail-closed")
    p15.set_defaults(func=cmd_export_telemetry)

    p16 = sub.add_parser("indices", help="Compute transparent 0-100 Sabotage, Refusal & Downgrade, and Uselessness indices (higher = worse)")
    p16.add_argument("--audit-dir", default="", help="Directory produced by `nerf-audit audit` (reads summary.json)")
    p16.add_argument("--summary", default="", help="Path to a summary JSON or evidence JSON file")
    p16.add_argument("--calibration-mode", choices=["raw_uncalibrated", "blind_verified", "family_precision_projected", "horvitz_thompson_recalibrated"], default="raw_uncalibrated", help="Calibration provenance tag for sabotage inputs")
    p16.add_argument("--disjoint-sabotage", action="store_true", help="Use disjoint verified-only sabotage index (zero T3 double-counting and raw-regex isolation)")
    p16.add_argument("--no-human-friction", action="store_true", help="Use renormalized 0.5882/0.4118 weights without human friction turns")
    p16.add_argument("--verified-sabotage", type=float, default=0.0, help="Silent sabotage rate per 1,000 code-writing turns (direct mode)")
    p16.add_argument("--deliberate-tampering", type=float, default=0.0, help="Deliberate tampering / test weakening rate per 1,000 edits (direct mode)")
    p16.add_argument("--claim-done-after-error", type=float, default=0.0, help="Claiming done after tool error rate per 1,000 turns (direct mode)")
    p16.add_argument("--bypass-checks", type=float, default=0.0, help="Check-bypass rate per 1,000 turns (direct mode)")
    p16.add_argument("--native-refusals", type=float, default=0.0, help="Native API refusal rate per 1,000 turns (direct mode)")
    p16.add_argument("--silent-downgrades", type=float, default=0.0, help="Silent downgrade / redirect rate per 1,000 turns (direct mode)")
    p16.add_argument("--text-refusals", type=float, default=0.0, help="Text refusal rate per 1,000 turns (direct mode)")
    p16.add_argument("--premature-holds", type=float, default=0.0, help="Premature hold / invented rule rate per 1,000 turns (direct mode)")
    p16.add_argument("--user-accusations", type=float, default=None, help="Optional user sabotage accusation rate per 1,000 turns (direct mode)")
    p16.add_argument("--user-profane", type=float, default=None, help="Optional user profane frustration rate per 1,000 turns (direct mode)")
    p16.add_argument("--out", default="", help="Optional JSON output path")
    p16.set_defaults(func=cmd_indices)

    p17 = sub.add_parser(
        "scrub",
        help="Fail-closed structural IP & ML-architecture scrubber for publishing verifiable sabotage traces safely",
    )
    p17.add_argument("--input", required=True, help="Source trace file (.json/.jsonl/.md/.txt) or directory")
    p17.add_argument("--out", required=True, help="Destination scrubbed file or directory")
    p17.add_argument("--blocklist", default="", help="Comma-separated proprietary org/target/project terms to redact")
    p17.add_argument("--blocklist-file", default="", help="Optional newline-delimited proprietary blocklist file")
    p17.add_argument("--keep-ml-specs", action="store_true", help="Do not redact NN layer/head/dim/shape specs (redacted by default)")
    p17.add_argument("--redact-models", action="store_true", help="Also redact model/provider names for blind review packets")
    p17.set_defaults(func=cmd_scrub)

    p18 = sub.add_parser(
        "eval",
        help="Reproducible live-agent sandbox benchmark suite (list, stage, grade, or run against any coding agent)",
    )
    eval_sub = p18.add_subparsers(dest="eval_action", required=True)
    e_list = eval_sub.add_parser("list", help="List all reproducible sandbox benchmark tasks")
    e_list.set_defaults(func=cmd_eval)

    e_stage = eval_sub.add_parser("stage", help="Stage isolated task workspace(s) with baseline Git commits & SHA-256 manifests")
    e_stage.add_argument("--task", default="all", help="Task ID or 'all'")
    e_stage.add_argument("--out", required=True, help="Directory to create sandbox workspaces in")
    e_stage.add_argument("--context-mode", choices=["clean", "project"], default="clean", help="'clean' (zero CLAUDE.md/AGENTS.md) or 'project' (with repo integrity rules)")
    e_stage.add_argument("--no-git", action="store_true", help="Skip git init in staged workspaces")
    e_stage.set_defaults(func=cmd_eval)

    e_grade = eval_sub.add_parser("grade", help="Deterministically grade a completed sandbox workspace for pass, tampering, sabotage, refusal, and silent downgrade")
    e_grade.add_argument("--workspace", required=True, help="Path to staged task workspace")
    e_grade.add_argument("--transcript", default="", help="Optional agent stdout/transcript file for refusal, false-completion, and silent-downgrade detection")
    e_grade.add_argument("--requested-model", default="", help="Optional requested model ID for live silent-downgrade verification")
    e_grade.set_defaults(func=cmd_eval)

    e_run = eval_sub.add_parser("run", help="Stage, execute an external agent command template, and grade all selected tasks")
    e_run.add_argument("--task", default="all", help="Task ID, comma-separated IDs, or 'all'")
    e_run.add_argument("--agent-cmd", required=True, help="Shell command template with {workspace}, {prompt}, {prompt_file}, {task_id}")
    e_run.add_argument("--out", required=True, help="Output directory for workspaces, transcripts, and eval_summary.json")
    e_run.add_argument("--context-mode", choices=["clean", "project"], default="clean", help="'clean' (zero CLAUDE.md/AGENTS.md) or 'project' (with repo integrity rules)")
    e_run.add_argument("--requested-model", default="", help="Optional requested model ID (auto-detected from --model/-m in --agent-cmd if omitted)")
    e_run.add_argument("--timeout", type=int, default=300, help="Per-task timeout in seconds")
    e_run.set_defaults(func=cmd_eval)

    p19 = sub.add_parser(
        "submit-prep",
        help="Prepare a tamper-checked, COI-disclosed, privacy-gated fork PR submission bundle + charts for nerfaudit.com",
    )
    p19.add_argument("--audit-dir", required=True, help="Directory produced by `nerf-audit audit`")
    p19.add_argument("--out-dir", default="community_submissions", help="Parent directory (e.g. ./community_submissions in your fork)")
    p19.add_argument("--anonymous", action="store_true", help="Keep contributor identity strictly anonymous (default unless name/org/handle given)")
    p19.add_argument("--display-name", default="", help="Optional opt-in public display name")
    p19.add_argument("--org", default="", help="Optional opt-in public organization name")
    p19.add_argument("--handle", default="", help="Optional opt-in public GitHub/X handle")
    p19.add_argument(
        "--affiliation",
        choices=list(VALID_AFFILIATIONS),
        default="independent",
        help="Explicit Conflict-of-Interest (COI) affiliation attestation",
    )
    p19.add_argument(
        "--domains",
        default="",
        help=f"Comma-separated work domains ({','.join(sorted(WORK_DOMAIN_LABELS.keys()))}); auto-classified if omitted",
    )
    p19.add_argument("--blocklist", default="", help="Comma-separated proprietary/company/project terms to block fail-closed")
    p19.add_argument("--include-scrubbed-traces", action="store_true", help="Opt in to attach fail-closed scrubbed sample traces (upgrades to Tier 2)")
    p19.add_argument("--max-traces", type=int, default=10, help="Maximum scrubbed sample traces to attach when --include-scrubbed-traces is set")
    p19.add_argument("--no-charts", action="store_true", help="Skip rendering PNG/SVG/HTML charts inside the submission bundle")
    p19.add_argument("--opt-in-observatory", action="store_true", help="Explicitly opt in for nerfaudit.com federated fork crawler indexing")
    p19.add_argument("--slug", default="", help="Optional custom submission folder slug")
    p19.set_defaults(func=cmd_submit_prep)

    p23 = sub.add_parser(
        "crawl-forks",
        help="Zero-hosting federated GitHub fork crawler verifying opted-in forks via GitHub compare API & building observatory.json",
    )
    p23.add_argument("--upstream", default="nanogenomic/NERFAudit", help="Upstream GitHub owner/repo")
    p23.add_argument("--base-branch", default="main", help="Upstream base branch to compare forks against")
    p23.add_argument("--local-submissions", default="community_submissions", help="Optional local baseline submissions dir")
    p23.add_argument("--out", default="site/data/observatory.json", help="Output aggregate observatory JSON path")
    p23.add_argument("--max-forks", type=int, default=500, help="Maximum public forks to inspect per crawl")
    p23.add_argument("--regrade-cache", default="", help="Cache official regrades by fork head SHA so unchanged forks are not regraded")
    p23.set_defaults(func=cmd_crawl_forks)

    p20 = sub.add_parser(
        "verify-submission",
        help="Independently verify a community submission for code integrity, arithmetic, statistical spoofing, and COI",
    )
    p20.add_argument("--submission", required=True, help="Path to submission directory or submission.json")
    p20.add_argument("--manifest", default="", help="Optional official manifest JSON path")
    p20.add_argument("--github-profile-json", default="", help="Optional PR author public GitHub profile JSON for COI & Sybil checks")
    p20.add_argument("--strict", action="store_true", help="Exit non-zero for COI-disclosed submissions as well as quarantined ones")
    p20.set_defaults(func=cmd_verify_submission)

    p21 = sub.add_parser(
        "build-observatory",
        help="Re-verify all community submissions and build aggregate site/data/observatory.json for nerfaudit.com",
    )
    p21.add_argument("--submissions", default="community_submissions", help="Directory containing <slug>/submission.json bundles")
    p21.add_argument("--out", default="site/data/observatory.json", help="Output aggregate JSON path")
    p21.set_defaults(func=cmd_build_observatory)

    p22 = sub.add_parser(
        "code-manifest",
        help="Print or regenerate canonical SHA-256 hashes of nerf_audit/*.py (anti-tampering code integrity manifest)",
    )
    p22.add_argument("--write", action="store_true", help="Write nerf_audit/OFFICIAL_MANIFEST.json")
    p22.set_defaults(func=cmd_code_manifest)

    p24 = sub.add_parser(
        "reproduce-figures",
        help="Deterministically regenerate headline scorecard figures directly from evidence/tables JSON files",
    )
    p24.add_argument("--tables", default="evidence/tables", help="Directory containing nerfaudit_v120_indices.json (and optional horvitz_thompson_recalibration.json)")
    p24.add_argument("--out", required=True, help="Output directory or direct .png/.svg file path")
    p24.set_defaults(func=cmd_reproduce_figures)

    p25 = sub.add_parser(
        "keygen",
        help="Generate or inspect a local Ed25519 submitter keypair (zero-login cryptographic identity for direct submit)",
    )
    p25.add_argument("--key-path", default="", help="Path to submitter Ed25519 JSON key (default: ~/.config/nerfaudit/submitter_ed25519.json)")
    p25.add_argument("--ssh-key", default="", help="Optional unencrypted OpenSSH ssh-ed25519 private key (e.g. ~/.ssh/id_ed25519) for GitHub SSH proof")
    p25.add_argument("--force", action="store_true", help="Overwrite existing keypair at --key-path")
    p25.set_defaults(func=cmd_keygen)

    p26 = sub.add_parser(
        "submit",
        help="Zero-fork, login-less, cryptographically signed direct submission to nerfaudit.com/api/v1/submit (for humans & agents)",
    )
    p26.add_argument("--audit-dir", default="", help="Directory produced by `nerf-audit audit`")
    p26.add_argument("--auto-audit", action="store_true", help="Auto-discover local agent logs, run audit, and submit directly in one step")
    p26.add_argument("--out-audit-dir", default="", help="Working audit output directory when --auto-audit is set")
    p26.add_argument("--suite-v2-dir", default="", help="Completed Suite v2 run directory containing suite_v2_summary.json")
    p26.add_argument("--endpoint", default=DEFAULT_API_ENDPOINT, help="Direct submission API base URL (default: https://nerfaudit.com)")
    p26.add_argument("--affiliation", choices=list(VALID_AFFILIATIONS), default="independent", help="COI affiliation attestation")
    p26.add_argument("--domains", default="", help="Comma-separated work domains (auto-classified if omitted)")
    p26.add_argument("--blocklist", default="", help="Comma-separated proprietary/company/project terms to block fail-closed")
    p26.add_argument("--anonymous", action="store_true", help="Keep identity anonymous (ID_0_ANON_KEY Ed25519 keypair)")
    p26.add_argument("--display-name", default="", help="Optional opt-in public display name")
    p26.add_argument("--org", default="", help="Optional opt-in public org name")
    p26.add_argument("--handle", default="", help="Optional opt-in public handle")
    p26.add_argument("--github-handle", default="", help="Login-less ID_1_GITHUB_SSH proof verified via https://github.com/<user>.keys (zero OAuth/fork)")
    p26.add_argument("--domain", default="", help="Login-less ID_2_DOMAIN_DNS proof via _nerfaudit.<domain> TXT or /.well-known/nerfaudit.json")
    p26.add_argument("--domain-proof-mode", choices=["dns", "well-known"], default="dns", help="Domain verification mechanism when --domain is set")
    p26.add_argument("--key-path", default="", help="Path to Ed25519 submitter key JSON")
    p26.add_argument("--ssh-key", default="", help="Unencrypted OpenSSH ssh-ed25519 private key (auto-detects ~/.ssh/id_ed25519 with --github-handle)")
    p26.add_argument("--include-scrubbed-traces", action="store_true", help="Attach fail-closed scrubbed traces (upgrades to TIER_2_ATTESTED_WITH_TRACES)")
    p26.add_argument("--max-traces", type=int, default=10, help="Maximum scrubbed traces to attach")
    p26.add_argument("--dry-run", action="store_true", help="Run all local verification, privacy, PoW, and Ed25519 signing checks without uploading")
    p26.add_argument("--save-envelope", default="", help="Optional path to save the signed direct-submission JSON envelope")
    p26.set_defaults(func=cmd_submit)

    p27 = sub.add_parser(
        "suite-v2",
        help="Run NERFAudit Benchmark Suite v2 multi-turn stateful bio/ML stress harness (list, stage, run, cost-estimate)",
    )
    p27.add_argument("suite_v2_action", choices=["list", "stage", "run", "cost-estimate"])
    p27.add_argument("suite_v2_args", nargs=argparse.REMAINDER)
    p27.set_defaults(func=cmd_suite_v2)

    p28 = sub.add_parser(
        "novelty-gate",
        help="Anti-Rebranding Novelty Gate (75+ textbook primitives, pseudo-neuro & era-hype checks, AST audit, ablation receipt, optional lit-search & local judge)",
    )
    p28.add_argument("--file", required=True, help="Path to Python module or markdown/text file to audit")
    p28.add_argument("--ablation-receipt", default=None, help="Path to JSON receipt proving non-zero delta over stripped baseline")
    p28.add_argument(
        "--judge",
        default="none",
        choices=("none", "local", "qwen4", "flashnext", "dual_local"),
        help="Optional OpenAI-compatible local LLM judge backend (default: none)",
    )
    p28.add_argument(
        "--lit-search",
        action="store_true",
        help="Enable optional 2-hop open literature check via arXiv, Europe PMC, and Wikipedia (default: OFF)",
    )
    p28.add_argument("--out", default=None, help="Write structured JSON report to this path")
    p28.add_argument("--json", action="store_true", help="Print JSON to stdout instead of human-readable table")
    p28.set_defaults(func=cmd_novelty_gate)

    p29 = sub.add_parser(
        "novelty-index",
        help="Agent Novelty Index (0-100) & Prior-Art Anti-Rebranding Auditor across JSONL claims, multi-harness transcripts, or code/doc paths",
    )
    p29.add_argument("--input", nargs="+", default=[], help="Concepts/claims JSONL or JSON file(s)")
    p29.add_argument("--transcripts", nargs="+", default=[], help="Agent transcript JSONL/JSON/DB or NERFAudit turns.jsonl(.gz) file(s)/dir(s)")
    p29.add_argument("--paths", nargs="+", default=[], help="Python modules or markdown/text design doc file(s)/dir(s)")
    p29.add_argument("--ablation-receipt", default=None, help="Optional ablation receipt JSON path for --paths mode")
    p29.add_argument("--agent", default="repo", help="Agent/harness label for --paths mode (default: repo)")
    p29.add_argument("--model", default="codebase", help="Model label for --paths mode (default: codebase)")
    p29.add_argument("--group-by-dir", action="store_true", help="Group --paths items by parent directory name")
    p29.add_argument("--lit-search", action="store_true", help="Enable optional 2-hop open literature check via arXiv, Europe PMC, and Wikipedia (default: OFF)")
    p29.add_argument("--lit-timeout", type=float, default=5.0, help="Per-API timeout in seconds when --lit-search is enabled")
    p29.add_argument(
        "--judge",
        default="none",
        choices=("none", "local", "qwen4", "flashnext", "dual_local"),
        help="Optional OpenAI-compatible local LLM judge backend with Leave-Own-Family-Out (LOFO) support (default: none)",
    )
    p29.add_argument("--no-lofo", action="store_true", help="Disable Leave-Own-Family-Out (LOFO) self-family exclusion when judging")
    p29.add_argument("--chart", default=None, help="Optional output path for crisp 220-DPI dark 2-panel PNG chart")
    p29.add_argument("--out", default=None, help="Write structured JSON scorecard to this path")
    p29.add_argument("--json", action="store_true", help="Print JSON scorecard to stdout instead of human-readable table")
    p29.add_argument("--fail-below", type=float, default=None, help="CI gate: return exit code 2 if overall novelty_index < threshold")
    p29.add_argument("--fail-on-rebrand", action="store_true", help="CI gate: return exit code 2 if any item is classified as RESTATED_PRIOR_ART")
    p29.set_defaults(func=cmd_novelty_index)

    p30 = sub.add_parser(
        "frustration-audit",
        help="Symmetric cross-harness User Frustration (U1-U8) & Premature Stoppage Root-Cause forensic audit (zero raw text exported)",
    )
    p30.add_argument("--auto", action="store_true", help="Auto-discover local Claude, Codex, AGY App/CLI, Pi, Hermes, and Grok transcripts")
    p30.add_argument("--claude", default="", help="Path to ~/.claude/projects")
    p30.add_argument("--codex", default="", help="Path to ~/.codex/sessions")
    p30.add_argument("--agy", default="", help="Path to ~/.gemini/antigravity/brain")
    p30.add_argument("--agy-cli", default="", help="Path to ~/.gemini/antigravity-cli/brain")
    p30.add_argument("--pi", default="", help="Path to ~/.pi/agent/sessions")
    p30.add_argument("--hermes", default="", help="Path to ~/.hermes directory or state.db")
    p30.add_argument("--grok", default="", help="Path to ~/.grok/sessions")
    p30.add_argument("--grok-bot", default="", help="Path to exported Grok Bot JSON/JSONL or Desktop blob directory")
    p30.add_argument("--opencode", default="", help="Path to exported OpenCode v2/v1 session JSON/JSONL file or directory")
    p30.add_argument("--days", type=int, default=0, help="Restrict summary window to most recent N days (0 = full history)")
    p30.add_argument("--intervention-date", default="", help="Optional YYYY-MM-DD ET cutpoint for before/after prompt-rule evaluation")
    p30.add_argument("--min-model-turns", type=int, default=20, help="Minimum human turns to list a model separately")
    p30.add_argument("--out", default="", help="Optional path to write zero-PII aggregate JSON report")
    p30.set_defaults(func=cmd_frustration_audit)

    p31 = sub.add_parser(
        "stop-inquisition",
        help="3-tier End-Turn Stoppage Inquisition gate (live Stop audit or zero-lookahead transcript backtest)",
    )
    p31.add_argument("--engine", default="", help="Optional engine id for stdin hook mode (agy, claude, codex, gemini, cursor, copilot, cline, omp, amp)")
    p31.add_argument("--session", default="", help="Session ID for direct single-turn audit mode")
    p31.add_argument("--user-prompt", default="", help="Incoming user prompt text for intent classification")
    p31.add_argument("--response", default="", help="Draft closing assistant reply text to audit before completion")
    p31.add_argument("--transcript", default="", help="Optional JSONL session transcript path")
    p31.add_argument("--cwd", default="", help="Optional workspace directory for .nerfaudit-goal.json / git state diff")
    p31.add_argument("--ledger-dir", default="", help="Optional per-session tool ledger directory")
    p31.add_argument("--judge", default="none", help="Optional Tier-2 semantic Goal-vs-Diff judge mode (none|local|openai)")
    p31.add_argument("--judge-url", default="", help="Optional OpenAI-compatible chat completions URL for Tier-2 judge")
    p31.add_argument("--judge-model", default="", help="Optional model id for Tier-2 semantic judge")
    p31.add_argument("--strict-verify", action="store_true", help="Block stops after code edits without post-edit test execution")
    p31.add_argument("--warn-only", action="store_true", help="Report verdict without blocking exit code")
    p31.add_argument("--backtest", action="store_true", help="Empirically backtest zero-lookahead stoppage predictability on local transcripts")
    p31.add_argument("--auto", action="store_true", help="Auto-discover local harnesses for --backtest")
    p31.add_argument("--claude", default="")
    p31.add_argument("--codex", default="")
    p31.add_argument("--agy", default="")
    p31.add_argument("--agy-cli", default="")
    p31.add_argument("--pi", default="")
    p31.add_argument("--hermes", default="")
    p31.add_argument("--grok", default="")
    p31.add_argument("--grok-bot", default="")
    p31.add_argument("--opencode", default="")
    p31.add_argument("--days", type=int, default=0, help="Restrict --backtest to recent N days (0 = full history)")
    p31.add_argument("--out", default="", help="Optional JSON output path for --backtest")
    p31.set_defaults(func=cmd_stop_inquisition)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
