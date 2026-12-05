/* Merge crawled observatory.json with live GET /api/v1/submissions.
   LLM grader totals stay keyed by grader id and are never summed unlabeled. */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.NERFAuditMerge = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function clone(v) {
    return JSON.parse(JSON.stringify(v));
  }

  function displayTierOf(sub) {
    if (sub && sub.display_tier) return String(sub.display_tier);
    var summary = (sub && sub.summary) || {};
    if (summary.display_tier) return String(summary.display_tier);
    var tier = String((sub && sub.verification_tier) || "");
    if (/QUARANTIN|REJECT/i.test(tier)) return "excluded";
    return "verified";
  }

  function countsTowardVerified(row) {
    var tier = row.display_tier;
    if (tier !== "verified" && tier !== "custom-harness") return false;
    if (row.quarantined) return false;
    if (row.coi_affiliated) return false;
    if (row.eligible_independent === false) return false;
    return true;
  }

  function rowFromDirect(sub) {
    var summary = sub.summary || {};
    var grader = sub.llm_grader || summary.llm_grader || {};
    var graderId = sub.llm_grader_id || grader.grader_id || grader.model || summary.llm_grader_id || "";
    var harnessField = sub.harness || summary.harness || "";
    var harnesses = Array.isArray(summary.harnesses) ? summary.harnesses.slice() : [];
    if (!harnesses.length && harnessField) harnesses = String(harnessField).split(",").filter(Boolean);
    var tier = displayTierOf(sub);
    return {
      submission_id: sub.submission_id,
      submitted_utc: sub.received_utc || "",
      source: "direct_api",
      fork_url: null,
      fork_diff_url: null,
      contributor_id: sub.key_id || sub.submission_id,
      attribution_mode: "direct_api",
      display_name: sub.identity_display || "Direct submission",
      organization: "",
      github_handle: "",
      tier: sub.verification_tier || "",
      display_tier: tier,
      quarantined: tier === "excluded",
      coi_affiliated: String(sub.coi_affiliation || "") !== "" && String(sub.coi_affiliation) !== "independent",
      coi_vendors: [],
      flags: Array.isArray(sub.flags) ? sub.flags : [],
      domains: [],
      domain_labels: [],
      turns: Number(summary.total_turns || summary.turns || 0),
      write_turns: Number(summary.total_write_turns || 0),
      tokens_billions: Number(summary.tokens_billions || 0),
      harnesses: harnesses,
      model: sub.model || summary.model || "",
      llm_grader_id: graderId,
      llm_grader: grader && graderId ? grader : null,
      coverage_badge: sub.coverage_badge || summary.coverage_badge || null,
      partial_disclosure: sub.partial_disclosure === true || summary.partial_disclosure === true,
      scrubbed_traces_count: Number(summary.scrubbed_traces_count || 0),
      submission_sha256: String(sub.payload_sha256 || "").slice(0, 16),
      code_verified: Boolean(sub.manifest_match),
      eligible_independent: sub.eligible_independent !== false && tier !== "excluded",
      errors: [],
      warnings: [],
    };
  }

  function graderBreakdown(registry) {
    var out = {};
    (registry || []).forEach(function (row) {
      var id = row && row.llm_grader_id;
      if (!id) return;
      if (!out[id]) out[id] = { grader_id: id, submissions: 0, verdicts: 0 };
      out[id].submissions += 1;
      var g = row.llm_grader || {};
      out[id].verdicts += Number(g.verdicts_count || 0);
    });
    return out;
  }

  function mergeObservatory(crawled, live) {
    var base = crawled && typeof crawled === "object" ? clone(crawled) : { registry: [], summary: {}, cohorts: {} };
    base.registry = Array.isArray(base.registry) ? base.registry : [];
    base.summary = base.summary || {};
    if (!live || !Array.isArray(live.submissions)) {
      base.llm_graders = graderBreakdown(base.registry);
      return { data: base, live_merged: false };
    }
    var seen = {};
    base.registry.forEach(function (row) {
      if (row && row.submission_id) seen[row.submission_id] = true;
    });
    var added = 0;
    var addedVerified = 0;
    live.submissions.forEach(function (sub) {
      if (!sub || !sub.submission_id || seen[sub.submission_id]) return;
      seen[sub.submission_id] = true;
      var row = rowFromDirect(sub);
      base.registry.push(row);
      added += 1;
      if (countsTowardVerified(row)) addedVerified += 1;
    });
    base.summary.total_submissions = base.registry.length;
    base.summary.independent_verified_contributors =
      Number(base.summary.independent_verified_contributors || 0) + addedVerified;
    base.summary.direct_api_merged = added;
    base.llm_graders = graderBreakdown(base.registry);
    base.live_api = { merged: true, added: added };
    return { data: base, live_merged: true, added: added };
  }

  return {
    mergeObservatory: mergeObservatory,
    graderBreakdown: graderBreakdown,
    displayTierOf: displayTierOf,
  };
});
