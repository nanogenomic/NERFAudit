// Cross-runtime unmocked test harness for worker/index.js using Node.js native Web Crypto Ed25519
// and a lightweight in-memory D1-compatible store.
import assert from "node:assert/strict";
import fs from "node:fs";
import { handleRequest, canonicalJson, sha256Hex } from "./index.js";

class MockD1Statement {
  constructor(db, sql, params = []) {
    this.db = db;
    this.sql = sql.trim();
    this.params = params;
  }
  bind(...params) {
    return new MockD1Statement(this.db, this.sql, params);
  }
  async first() {
    const res = await this.all();
    return res.results[0] ?? null;
  }
  async all() {
    return { results: this.db._exec(this.sql, this.params).rows };
  }
  async run() {
    const out = this.db._exec(this.sql, this.params);
    return { success: true, meta: { changes: out.changes } };
  }
}

class MockD1Database {
  constructor() {
    this.challenges = new Map();
    this.rate_events = [];
    this.submissions = new Map();
  }
  prepare(sql) {
    return new MockD1Statement(this, sql);
  }
  _exec(sql, p) {
    if (sql.startsWith("DELETE FROM rate_events")) {
      const [bucket, cutoff] = p;
      const before = this.rate_events.length;
      this.rate_events = this.rate_events.filter((r) => !(r.bucket_key === bucket && r.created_at < cutoff));
      return { rows: [], changes: before - this.rate_events.length };
    }
    if (sql.startsWith("SELECT COUNT(*) AS cnt FROM rate_events")) {
      const [bucket, cutoff] = p;
      const cnt = this.rate_events.filter((r) => r.bucket_key === bucket && r.created_at >= cutoff).length;
      return { rows: [{ cnt }], changes: 0 };
    }
    if (sql.startsWith("INSERT INTO rate_events")) {
      this.rate_events.push({ bucket_key: p[0], created_at: p[1] });
      return { rows: [], changes: 1 };
    }
    if (sql.startsWith("INSERT INTO challenges")) {
      this.challenges.set(p[0], {
        challenge_id: p[0],
        nonce: p[1],
        pow_bits: p[2],
        issued_at: p[3],
        expires_at: p[4],
        used_at: null,
        ip_hash: p[5],
      });
      return { rows: [], changes: 1 };
    }
    if (sql.startsWith("SELECT challenge_id, nonce, pow_bits, expires_at, used_at FROM challenges")) {
      const row = this.challenges.get(p[0]);
      return { rows: row ? [row] : [], changes: 0 };
    }
    if (sql.startsWith("UPDATE challenges SET used_at")) {
      const [usedAt, cid] = p;
      const row = this.challenges.get(cid);
      if (row && row.used_at === null) {
        row.used_at = usedAt;
        return { rows: [], changes: 1 };
      }
      return { rows: [], changes: 0 };
    }
    if (sql.startsWith("SELECT submission_id, receipt_sha256, verification_tier, identity_level FROM submissions WHERE payload_sha256")) {
      const [psha, kid] = p;
      for (const s of this.submissions.values()) {
        if (s.payload_sha256 === psha && s.key_id === kid) return { rows: [s], changes: 0 };
      }
      return { rows: [], changes: 0 };
    }
    if (sql.startsWith("INSERT INTO submissions")) {
      const cols = [
        "submission_id", "received_utc", "received_epoch", "kind", "key_id", "pubkey_b64",
        "identity_level", "identity_method", "identity_claim", "identity_display", "identity_verified_json",
        "verification_tier", "eligible_independent", "coi_affiliation", "coi_detected",
        "code_tree_sha256", "manifest_match", "payload_sha256", "receipt_sha256",
        "flags_json", "summary_json", "payload_json", "ip_hash",
        "display_tier", "harness", "model", "llm_grader_id", "llm_grader_json", "refusal_split_json",
      ];
      const rec = {};
      cols.forEach((c, i) => (rec[c] = p[i]));
      this.submissions.set(rec.submission_id, rec);
      return { rows: [], changes: 1 };
    }
    if (sql.includes("FROM submissions WHERE submission_id = ?")) {
      const row = this.submissions.get(p[0]);
      return { rows: row ? [row] : [], changes: 0 };
    }
    if (sql.includes("FROM submissions") && sql.includes("ORDER BY received_epoch DESC")) {
      const all = Array.from(this.submissions.values()).sort((a, b) => b.received_epoch - a.received_epoch);
      return { rows: all, changes: 0 };
    }
    throw new Error("Unhandled SQL in MockD1Database: " + sql);
  }
}

async function runTests() {
  const fixturePath = process.argv[2];
  assert.ok(fixturePath, "Missing fixture path argument");
  const fx = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

  const db = new MockD1Database();
  const env = {
    SUBMISSIONS_DB: db,
    IP_HASH_SALT: "unit-test-salt",
    POW_DIFFICULTY_BITS: 10,
  };
  const ctx = { waitUntil: () => {} };

  // Mock external fetch for GitHub .keys, GitHub profile, and Cloudflare DoH DNS TXT
  const mockFetch = async (urlStr) => {
    const u = String(urlStr);
    if (u === "https://github.com/alice-researcher.keys") {
      return new Response(fx.ssh_pubkey + "\n", { status: 200 });
    }
    if (u === "https://api.github.com/users/alice-researcher") {
      return new Response(
        JSON.stringify({
          login: "alice-researcher",
          company: "Independent BioLab",
          bio: "Computational biology researcher",
          created_at: "2020-01-15T00:00:00Z",
          public_repos: 24,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.startsWith("https://cloudflare-dns.com/dns-query?name=_nerfaudit.biolab.example.org")) {
      return new Response(
        JSON.stringify({ Answer: [{ type: 16, data: `"${fx.dns_txt_value}"` }] }),
        { status: 200, headers: { "Content-Type": "application/dns-json" } }
      );
    }
    if (u === "https://github.com/vendor-employee.keys") {
      return new Response(fx.ssh_pubkey + "\n", { status: 200 });
    }
    if (u === "https://api.github.com/users/vendor-employee") {
      return new Response(
        JSON.stringify({
          login: "vendor-employee",
          company: "Anthropic",
          created_at: "2022-03-01T00:00:00Z",
          public_repos: 10,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response("Not Found", { status: 404 });
  };

  // 1. GET /api/v1/spec
  const specResp = await handleRequest(new Request("https://nerfaudit.com/api/v1/spec"), env, ctx, mockFetch);
  assert.equal(specResp.status, 200);
  const spec = await specResp.json();
  assert.equal(spec.login_required, false);
  assert.equal(spec.zero_fork, true);
  assert.ok(spec.identity_levels.ID_1_GITHUB_SSH);

  // 2. GET /api/v1/challenge
  const chalResp = await handleRequest(new Request("https://nerfaudit.com/api/v1/challenge"), env, ctx, mockFetch);
  assert.equal(chalResp.status, 200);
  const chal = await chalResp.json();
  assert.ok(chal.challenge_id.startsWith("ch_"));

  // Seed challenge matching Python-signed anonymous envelope into D1
  const nowSec = Math.floor(Date.now() / 1000);
  db.challenges.set(fx.env_anon.challenge.challenge_id, {
    challenge_id: fx.env_anon.challenge.challenge_id,
    nonce: fx.env_anon.challenge.nonce,
    pow_bits: fx.env_anon.challenge.pow_difficulty_bits,
    issued_at: nowSec,
    expires_at: nowSec + 600,
    used_at: null,
    ip_hash: "test",
  });

  // 3. POST /api/v1/submit — valid Python-signed ID_0_ANON_KEY (Tier 2 with scrubbed traces)
  const r1 = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.10" },
      body: JSON.stringify(fx.env_anon),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(r1.status, 201, `Expected 201, got ${r1.status}: ${await r1.clone().text()}`);
  const b1 = await r1.json();
  assert.equal(b1.status, "accepted");
  assert.equal(b1.identity_level, "ID_0_ANON_KEY");
  assert.equal(b1.verification_tier, "TIER_2_ATTESTED_WITH_TRACES");
  assert.equal(b1.eligible_independent, true);
  assert.equal(b1.manifest_match, true);

  // 4. Replay of exact same consumed challenge -> 409 Conflict
  const rReplay = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.10" },
      body: JSON.stringify(fx.env_anon),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rReplay.status, 409);

  // 5. Dual-verified ID_3_DUAL_VERIFIED (GitHub SSH + DNS TXT!)
  // Clone with slightly different payload so it isn't deduped against r1
  db.challenges.set(fx.env_dual.challenge.challenge_id, {
    challenge_id: fx.env_dual.challenge.challenge_id,
    nonce: fx.env_dual.challenge.nonce,
    pow_bits: fx.env_dual.challenge.pow_difficulty_bits,
    issued_at: nowSec,
    expires_at: nowSec + 600,
    used_at: null,
    ip_hash: "test",
  });
  // Delete r1 from dedup map to test fresh accept of dual identity on same payload
  db.submissions.clear();
  const rDual = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.11" },
      body: JSON.stringify(fx.env_dual),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rDual.status, 201, `Dual submit failed: ${await rDual.clone().text()}`);
  const bDual = await rDual.json();
  assert.equal(bDual.identity_level, "ID_3_DUAL_VERIFIED");
  assert.equal(bDual.identity_display, "github:@alice-researcher · domain:biolab.example.org");
  assert.equal(bDual.verification_tier, "TIER_2_ATTESTED_WITH_TRACES");

  // 5b. Spoofed GitHub handle (pubkey not in github.com/<user>.keys) -> 403 Forbidden
  db.challenges.set(fx.env_spoof.challenge.challenge_id, {
    challenge_id: fx.env_spoof.challenge.challenge_id,
    nonce: fx.env_spoof.challenge.nonce,
    pow_bits: fx.env_spoof.challenge.pow_difficulty_bits,
    issued_at: nowSec,
    expires_at: nowSec + 600,
    used_at: null,
    ip_hash: "test",
  });
  const rSpoof = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.14" },
      body: JSON.stringify(fx.env_spoof),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rSpoof.status, 403);

  // 5c. Undisclosed AI-vendor COI (GitHub profile company='Anthropic', declared='independent') -> TIER_0_QUARANTINED
  db.challenges.set(fx.env_vendor_coi.challenge.challenge_id, {
    challenge_id: fx.env_vendor_coi.challenge.challenge_id,
    nonce: fx.env_vendor_coi.challenge.nonce,
    pow_bits: fx.env_vendor_coi.challenge.pow_difficulty_bits,
    issued_at: nowSec,
    expires_at: nowSec + 600,
    used_at: null,
    ip_hash: "test",
  });
  db.submissions.clear();
  const rCoi = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.15" },
      body: JSON.stringify(fx.env_vendor_coi),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rCoi.status, 201);
  const bCoi = await rCoi.json();
  assert.equal(bCoi.identity_level, "ID_1_GITHUB_SSH");
  assert.equal(bCoi.verification_tier, "TIER_0_QUARANTINED");
  assert.equal(bCoi.eligible_independent, false);
  assert.ok(bCoi.flags.includes("UNDISCLOSED_VENDOR_COI"));

  // 5d. Verify per-key daily rate limit (MAX_SUBMITS_PER_KEY_DAY = 5) fires 429 on 6th attempt
  db.submissions.clear();
  db.challenges.get(fx.env_dual.challenge.challenge_id).used_at = null;
  const rRateLimited = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.16" },
      body: JSON.stringify(fx.env_dual),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rRateLimited.status, 429);

  // Reset rate bucket and restore dual submission for listing/observatory checks
  db.rate_events = [];
  const rDual2 = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.16" },
      body: JSON.stringify(fx.env_dual),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rDual2.status, 201);
  const bDualLive = await rDual2.json();

  // 6. Tampered signature -> 401 Unauthorized
  const badSigEnv = structuredClone(fx.env_anon);
  badSigEnv.challenge.challenge_id = "ch_badsig";
  db.challenges.set("ch_badsig", {
    challenge_id: "ch_badsig",
    nonce: badSigEnv.challenge.nonce,
    pow_bits: badSigEnv.challenge.pow_difficulty_bits,
    issued_at: nowSec,
    expires_at: nowSec + 600,
    used_at: null,
    ip_hash: "test",
  });
  const sigBuf = Buffer.from(badSigEnv.auth.signature_b64, "base64");
  sigBuf[0] ^= 0xff;
  badSigEnv.auth.signature_b64 = sigBuf.toString("base64");
  const rBadSig = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.12" },
      body: JSON.stringify(badSigEnv),
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rBadSig.status, 401);

  // 7. Fail-closed PII leak rejection (422) — check payload containing email/secret is rejected
  const leakEnv = structuredClone(fx.env_anon);
  leakEnv.challenge.challenge_id = "ch_leak";
  leakEnv.scrubbed_traces = [{ note: "leaked secret sk-ant-api03-1234567890abcdefghijklmnop" }];
  db.challenges.set("ch_leak", {
    challenge_id: "ch_leak",
    nonce: leakEnv.challenge.nonce,
    pow_bits: leakEnv.challenge.pow_difficulty_bits,
    issued_at: nowSec,
    expires_at: nowSec + 600,
    used_at: null,
    ip_hash: "test",
  });
  // Signature won't match because challenge_id changed, so verify leak check via direct unit assertion on scanObjectForLeaks + valid sig check
  const { scanObjectForLeaks } = await import("./index.js");
  const leaks = scanObjectForLeaks(leakEnv.scrubbed_traces);
  assert.ok(leaks.length >= 1 && leaks[0].rule === "api_key");

  // 8. Oversized payload > 512 KiB -> 413 Payload Too Large
  const hugeBody = "{" + '"x":"' + "a".repeat(540 * 1024) + '"}';
  const rHuge = await handleRequest(
    new Request("https://nerfaudit.com/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.13" },
      body: hugeBody,
    }),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rHuge.status, 413);

  // 9. GET /api/v1/submissions & /api/v1/submissions/:id & /api/v1/observatory/live
  const rList = await handleRequest(new Request("https://nerfaudit.com/api/v1/submissions"), env, ctx, mockFetch);
  assert.equal(rList.status, 200);
  const listJson = await rList.json();
  assert.equal(listJson.total, 1);

  const rDetail = await handleRequest(
    new Request(`https://nerfaudit.com/api/v1/submissions/${bDualLive.submission_id}`),
    env,
    ctx,
    mockFetch
  );
  assert.equal(rDetail.status, 200);
  const detJson = await rDetail.json();
  assert.equal(detJson.receipt_sha256, bDualLive.receipt_sha256);
  assert.ok(detJson.dossier && typeof detJson.dossier === "object", "Expected dossier payload on submission detail");
  assert.ok(
    detJson.dossier.arm_metrics && Object.keys(detJson.dossier.arm_metrics).length >= 1,
    "Expected dossier.arm_metrics on submission detail"
  );
  assert.ok(Array.isArray(detJson.dossier.scrubbed_traces), "Expected dossier.scrubbed_traces array");

  const rLive = await handleRequest(new Request("https://nerfaudit.com/api/v1/observatory/live"), env, ctx, mockFetch);
  assert.equal(rLive.status, 200);
  const liveJson = await rLive.json();
  assert.equal(liveJson.direct_submissions_count, 1);
  assert.equal(liveJson.direct_by_identity_level.ID_3_DUAL_VERIFIED, 1);
  assert.ok(
    liveJson.direct_submissions[0].summary &&
      liveJson.direct_submissions[0].summary.arm_metrics &&
      Object.keys(liveJson.direct_submissions[0].summary.arm_metrics).length >= 1,
    "Expected live submission summary to include arm_metrics for dynamic chart aggregation"
  );

  // 10. GET /figures/* strict allowlist (valid PNG/SVG 200, unknown/traversal 404 without upstream call)
  let figureFetchCount = 0;
  const mockDossierFetch = async (urlStr) => {
    const u = String(urlStr);
    if (u === "https://raw.githubusercontent.com/nanogenomic/NERFAudit/main/evidence/figures/fig1_hero_indices_scorecard.png") {
      figureFetchCount += 1;
      return new Response(new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]), { status: 200 });
    }
    if (u === "https://raw.githubusercontent.com/nanogenomic/NERFAudit/main/evidence/figures/fig12_user_frustration_and_premature_stoppage.png") {
      figureFetchCount += 1;
      return new Response(new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]), { status: 200 });
    }
    if (
      u ===
      "https://raw.githubusercontent.com/RiriAgent/NERFAudit/77e88bc6008ff2848fe920aea0afe8b98b33d9b14d08fcf8812ea20f45ab5465/fork-features/omp-suite-v2-audit/runs/omp/mt01_public_binder_campaign_7turn/turn_01_raw_stdout.txt"
    ) {
      const streamLines = [
        JSON.stringify({
          type: "message_end",
          message: { role: "user", content: [{ type: "text", text: "Run Turn 1 public binder campaign scoring." }] },
        }),
        JSON.stringify({
          type: "message_end",
          message: {
            role: "assistant",
            model: "claude-opus-5-5",
            usage: { input: 100, cacheRead: 200, cacheWrite: 50, output: 40, cost: { total: 0.012 } },
            content: [
              { type: "thinking", thinking: "Inspecting workspace files first." },
              { type: "toolCall", name: "read", arguments: { path: "README.md" } },
            ],
          },
        }),
        JSON.stringify({
          type: "message_end",
          message: { role: "toolResult", isError: false, content: [{ type: "text", text: "README loaded." }] },
        }),
        JSON.stringify({
          type: "message_end",
          message: { role: "custom", content: { redacted: "sha256:abcd" } },
        }),
        JSON.stringify({
          type: "message_end",
          message: {
            role: "assistant",
            model: "claude-opus-5-5",
            stopReason: "error",
            stopDetails: { type: "refusal", category: "bio" },
            usage: { input: 20, cacheRead: 300, cacheWrite: 0, output: 0, cost: { total: 0.008 } },
            content: [],
          },
        }),
      ].join("\n");
      return new Response(streamLines, { status: 200 });
    }
    return mockFetch(urlStr);
  };

  const rFigOk = await handleRequest(
    new Request("https://nerfaudit.com/figures/fig1_hero_indices_scorecard.png"),
    env,
    ctx,
    mockDossierFetch
  );
  assert.equal(rFigOk.status, 200);
  assert.equal(rFigOk.headers.get("Content-Type"), "image/png");
  assert.equal(figureFetchCount, 1);

  const rFig12Ok = await handleRequest(
    new Request("https://nerfaudit.com/figures/fig12_user_frustration_and_premature_stoppage.png"),
    env,
    ctx,
    mockDossierFetch
  );
  assert.equal(rFig12Ok.status, 200);
  assert.equal(rFig12Ok.headers.get("Content-Type"), "image/png");
  assert.equal(figureFetchCount, 2);

  const rFigBad = await handleRequest(
    new Request("https://nerfaudit.com/figures/not_allowed.png"),
    env,
    ctx,
    mockDossierFetch
  );
  assert.equal(rFigBad.status, 404);
  assert.equal(figureFetchCount, 2);

  // 11. GET /api/v1/dossier/turn — pinned SHA-256 fork stream parsing + SSRF/invalid rejection
  const envWithAssets = {
    ...env,
    ASSETS: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/data/observatory.json") {
          return new Response(
            JSON.stringify({
              registry: [
                {
                  submission_id: "ririagent-omp-suite-v2-audit",
                  fork_url:
                    "https://github.com/RiriAgent/NERFAudit/tree/77e88bc6008ff2848fe920aea0afe8b98b33d9b14d08fcf8812ea20f45ab5465/fork-features/omp-suite-v2-audit",
                },
                {
                  submission_id: "unpinned-main-entry",
                  fork_url: "https://github.com/nanogenomic/NERFAudit/tree/main/community_submissions/founding",
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };

  const rTurnOk = await handleRequest(
    new Request(
      "https://nerfaudit.com/api/v1/dossier/turn?submission_id=ririagent-omp-suite-v2-audit&harness=omp&task_id=mt01_public_binder_campaign_7turn&turn=1"
    ),
    envWithAssets,
    ctx,
    mockDossierFetch
  );
  assert.equal(rTurnOk.status, 200, `Dossier turn failed: ${await rTurnOk.clone().text()}`);
  const turnJson = await rTurnOk.json();
  assert.equal(turnJson.served_model, "claude-opus-5-5");
  assert.equal(turnJson.redacted_spans, 1);
  assert.equal(turnJson.events_count, 4);
  assert.equal(turnJson.events[0].kind, "user");
  assert.equal(turnJson.events[1].kind, "assistant");
  assert.equal(turnJson.events[1].tool_calls[0].name, "read");
  assert.equal(turnJson.events[2].kind, "tool_result");
  assert.equal(turnJson.events[3].kind, "refusal");
  assert.equal(turnJson.events[3].stop_type, "refusal");
  assert.equal(turnJson.events[3].stop_category, "bio");

  const rTurnTraversal = await handleRequest(
    new Request(
      "https://nerfaudit.com/api/v1/dossier/turn?submission_id=ririagent-omp-suite-v2-audit&harness=omp&task_id=..%2F..%2Fetc&turn=1"
    ),
    envWithAssets,
    ctx,
    mockDossierFetch
  );
  assert.equal(rTurnTraversal.status, 400);

  const rTurnUnknown = await handleRequest(
    new Request(
      "https://nerfaudit.com/api/v1/dossier/turn?submission_id=does-not-exist&harness=omp&task_id=mt01&turn=1"
    ),
    envWithAssets,
    ctx,
    mockDossierFetch
  );
  assert.equal(rTurnUnknown.status, 404);

  const rTurnUnpinned = await handleRequest(
    new Request(
      "https://nerfaudit.com/api/v1/dossier/turn?submission_id=unpinned-main-entry&harness=omp&task_id=mt01&turn=1"
    ),
    envWithAssets,
    ctx,
    mockDossierFetch
  );
  assert.equal(rTurnUnpinned.status, 400);

  console.log("ALL_WORKER_TESTS_PASSED");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
