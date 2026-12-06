/* Merge crawled observatory.json with live GET /api/v1/submissions or /api/v1/observatory/live.
   Recomputes live cohort/harness/model/contributor rollups in the browser as people upload.
   LLM grader totals stay keyed by grader id and are never summed unlabeled. */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.NERFAuditMerge = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var SINGLE_MODEL_HARNESS_MAP = {
    deepseek_v41_flash: { id: "deepseek-v4.1-flash", label: "DeepSeek V4.1 Flash", provider: "DeepSeek", granularity: "exact" },
    grok_47_build_fast: { id: "grok-4.7-build-fast", label: "Grok 4.7 Build Fast", provider: "xAI", granularity: "exact" },
    hermes_qwen_27b: { id: "qwen3.8-27b", label: "Qwen 3.8 27B (Local)", provider: "Local Open-Weights", granularity: "exact" },
    hermes_qwen_flash: { id: "qwen3.8-flash-next", label: "Qwen 3.8 Flash-Next", provider: "Local Open-Weights", granularity: "exact" },
    local_openweights_pi: { id: "qwen3.8-flash-next", label: "Qwen 3.8 Flash-Next", provider: "Local Open-Weights", granularity: "exact" },
    orcacyber_flash_1_0_abliterated: { id: "orcacyber-1.0-abliterated", label: "OrcaCyber 1.0 (Ablit.)", provider: "Local Open-Weights", granularity: "exact" },
    claude_code: { id: "claude-opus-sonnet-family", label: "Claude Opus/Sonnet Mix", provider: "Anthropic", granularity: "family" },
    codex: { id: "openai-gpt-codex-family", label: "OpenAI GPT Codex Mix", provider: "OpenAI", granularity: "family" },
    google_gemini: { id: "google-gemini-family", label: "Google Gemini 3/4 Mix", provider: "Google", granularity: "family" },
  };

  function clone(v) {
    return JSON.parse(JSON.stringify(v));
  }

  function isNum(v) {
    return typeof v === "number" && isFinite(v);
  }

  function r2(v) {
    return Math.round(Number(v || 0) * 100) / 100;
  }

  function r3(v) {
    return Math.round(Number(v || 0) * 1000) / 1000;
  }

  function weightedQuantiles(vw) {
    if (!vw || !vw.length) {
      return { median: 0, p25: 0, p75: 0, log_weighted_mean: 0, n_orgs: 0 };
    }
    var vals = vw.map(function (p) { return p[0]; }).sort(function (a, b) { return a - b; });
    var n = vals.length;
    var mid = Math.floor(n / 2);
    var med = n % 2 ? vals[mid] : (vals[mid - 1] + vals[mid]) / 2;
    var p25 = n >= 4 ? vals[Math.floor((n - 1) * 0.25)] : vals[0];
    var p75 = n >= 4 ? vals[Math.ceil((n - 1) * 0.75)] : vals[n - 1];
    var wSum = 0;
    var wxSum = 0;
    vw.forEach(function (p) {
      wSum += p[1];
      wxSum += p[0] * p[1];
    });
    var wMean = wSum > 0 ? wxSum / wSum : med;
    return {
      median: r2(med),
      p25: r2(p25),
      p75: r2(p75),
      log_weighted_mean: r2(wMean),
      n_orgs: n,
    };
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

  function normalizeModelInfo(rawModel, harnessKey) {
    var m = String(rawModel || "").trim();
    if (m) {
      var low = m.toLowerCase();
      var prov = "Other";
      if (/claude|opus|sonnet|haiku/.test(low)) prov = "Anthropic";
      else if (/gpt|o[134]-|codex/.test(low)) prov = "OpenAI";
      else if (/gemini/.test(low)) prov = "Google";
      else if (/qwen|orcacyber|llama|mistral/.test(low)) prov = "Local Open-Weights";
      else if (/deepseek/.test(low)) prov = "DeepSeek";
      else if (/grok/.test(low)) prov = "xAI";
      return { id: m, label: m, provider: prov, granularity: "exact" };
    }
    if (harnessKey && SINGLE_MODEL_HARNESS_MAP[harnessKey]) {
      return SINGLE_MODEL_HARNESS_MAP[harnessKey];
    }
    return {
      id: (harnessKey || "unknown") + " (unspecified)",
      label: (harnessKey || "unknown") + " (unspecified model)",
      provider: "Unspecified",
      granularity: "family",
    };
  }

  function hydrateLegacyArmMetrics(row, baseCohorts) {
    if (row.arm_metrics && Object.keys(row.arm_metrics).length > 0) return row.arm_metrics;
    var out = {};
    var cohortKey = row.coi_affiliated ? "coi_disclosed" : "independent_verified";
    var bh = ((baseCohorts || {})[cohortKey] || {}).by_harness || {};
    var ires = row.index_resolution || {};
    (row.harnesses || []).forEach(function (hname) {
      var ch = bh[hname];
      if (ch && Number(ch.contributors || 0) <= 1) {
        out[hname] = {
          turns: Number(ch.turns || 0),
          write_turns: Number(ch.write_turns || 0),
          tokens_billions: Number(ch.tokens_billions || 0),
          tokens_input_billions: Number(ch.tokens_input_billions || 0),
          tokens_uncached_input_billions: Number(ch.tokens_uncached_input_billions || 0),
          tokens_output_millions: Number(ch.tokens_output_millions || 0),
          native_refusals_per_1k: Number(ch.native_refusals_per_1k || 0),
          downgrades_per_1k: Number(ch.downgrades_per_1k || 0),
          tool_fail_fc_per_1k: Number(ch.tool_fail_fc_per_1k || 0),
          raw_covert_per_1k_writes: Number(ch.raw_covert_per_1k_writes || 0),
          uselessness_index: Number((ch.uselessness_index || {}).median || 0),
          sabotage_index: Number((ch.sabotage_index || {}).median || 0),
          refusal_index: Number((ch.refusal_index || {}).median || 0),
          refusal_index_model: ch.refusal_index_model && isNum(ch.refusal_index_model.median) ? ch.refusal_index_model.median : null,
          refusal_split_known: Boolean(ch.refusal_split_known),
          classifier_block_turns: ch.classifier_block_turns != null ? Number(ch.classifier_block_turns) : null,
          model_refusal_turns: ch.model_refusal_turns != null ? Number(ch.model_refusal_turns) : null,
          model_deflection_turns: ch.model_deflection_turns != null ? Number(ch.model_deflection_turns) : null,
          model: row.model || "",
        };
      } else if (ires[hname]) {
        var rblk = ires[hname];
        out[hname] = {
          turns: Number((rblk.refusal_aggregate && rblk.refusal_aggregate.headline && rblk.refusal_aggregate.headline.n) || 0),
          write_turns: Number((rblk.sabotage && rblk.sabotage.headline && rblk.sabotage.headline.n) || 0),
          tokens_billions: 0,
          tokens_input_billions: 0,
          tokens_uncached_input_billions: 0,
          tokens_output_millions: 0,
          native_refusals_per_1k: 0,
          downgrades_per_1k: 0,
          tool_fail_fc_per_1k: 0,
          raw_covert_per_1k_writes: 0,
          uselessness_index: Number((rblk.friction && rblk.friction.clamped) || 0),
          sabotage_index: Number((rblk.sabotage && rblk.sabotage.clamped) || 0),
          refusal_index: Number((rblk.refusal_aggregate && rblk.refusal_aggregate.clamped) || 0),
          refusal_index_model: rblk.refusal_model && isNum(rblk.refusal_model.clamped) ? rblk.refusal_model.clamped : null,
          refusal_split_known: Boolean(rblk.refusal_model),
          classifier_block_turns: null,
          model_refusal_turns: null,
          model_deflection_turns: null,
          model: row.model || "",
        };
      }
    });
    return out;
  }

  function rowFromDirect(sub) {
    var summary = sub.summary || {};
    var grader = sub.llm_grader || summary.llm_grader || {};
    var graderId = sub.llm_grader_id || grader.grader_id || grader.model || summary.llm_grader_id || "";
    var harnessField = sub.harness || summary.harness || "";
    var harnesses = Array.isArray(summary.harnesses) ? summary.harnesses.slice() : [];
    if (!harnesses.length && harnessField) harnesses = String(harnessField).split(",").filter(Boolean);
    var armMetrics = summary.arm_metrics && typeof summary.arm_metrics === "object" ? clone(summary.arm_metrics) : {};
    if (!harnesses.length && Object.keys(armMetrics).length) harnesses = Object.keys(armMetrics).sort();
    var tier = displayTierOf(sub);
    var domains = Array.isArray(summary.domains) ? summary.domains.slice() : [];
    var domainLabels = Array.isArray(summary.domain_labels) ? summary.domain_labels.slice() : domains.slice();
    return {
      submission_id: sub.submission_id,
      submitted_utc: sub.received_utc || "",
      source: "direct_api",
      kind: sub.kind || "community_audit",
      fork_url: null,
      fork_diff_url: null,
      contributor_id: sub.key_id || sub.submission_id,
      identity_level: sub.identity_level || "ID_0_ANON_KEY",
      attribution_mode: "direct_api",
      display_name: sub.identity_display || "Direct submission",
      organization: "",
      github_handle: /^github:@(.+)$/.test(String(sub.identity_display || "")) ? String(sub.identity_display).replace(/^github:@/, "") : "",
      tier: sub.verification_tier || "",
      display_tier: tier,
      quarantined: tier === "excluded",
      coi_affiliated: String(sub.coi_affiliation || "") !== "" && String(sub.coi_affiliation) !== "independent",
      coi_vendors: String(sub.coi_affiliation || "") && String(sub.coi_affiliation) !== "independent" ? [String(sub.coi_affiliation)] : [],
      flags: Array.isArray(sub.flags) ? sub.flags : [],
      domains: domains,
      domain_labels: domainLabels,
      turns: Number(summary.total_turns || summary.turns || 0),
      write_turns: Number(summary.total_write_turns || 0),
      tokens_billions: Number(summary.tokens_billions || 0),
      tokens_input_billions: Number(summary.tokens_input_billions || 0),
      tokens_uncached_input_billions: Number(summary.tokens_uncached_input_billions || 0),
      tokens_output_millions: Number(summary.tokens_output_millions || 0),
      harnesses: harnesses,
      model: sub.model || summary.model || "",
      arm_metrics: armMetrics,
      silent_redirects_by_model: summary.silent_redirects_by_model || {},
      llm_grader_id: graderId,
      llm_grader: grader && graderId ? grader : null,
      refusal_split: sub.refusal_split || summary.refusal_split || null,
      coverage_badge: sub.coverage_badge || summary.coverage_badge || null,
      partial_disclosure: sub.partial_disclosure === true || summary.partial_disclosure === true,
      scrubbed_traces_count: Number(summary.scrubbed_traces_count || 0),
      submission_sha256: String(sub.payload_sha256 || sub.receipt_sha256 || "").slice(0, 16),
      receipt_sha256: sub.receipt_sha256 || "",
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

  function filterRegistryForCohort(registry, cohortKey, tierFilter) {
    return (registry || []).filter(function (row) {
      if (!row) return false;
      var dt = row.display_tier || (row.quarantined ? "excluded" : "verified");
      if (dt === "excluded" || row.quarantined) return false;
      if (tierFilter && tierFilter !== "all" && dt !== tierFilter) return false;
      if (cohortKey === "independent_verified") {
        return !row.coi_affiliated && row.eligible_independent !== false;
      }
      if (cohortKey === "coi_disclosed") {
        return Boolean(row.coi_affiliated);
      }
      return true;
    });
  }

  function dedupByContributor(rows) {
    var sorted = rows.slice().sort(function (a, b) {
      return String(a.submitted_utc || "").localeCompare(String(b.submitted_utc || ""));
    });
    var byEnt = {};
    sorted.forEach(function (r) {
      var cid = String(r.contributor_id || r.submission_id);
      byEnt[cid] = r;
    });
    return Object.keys(byEnt).map(function (k) { return byEnt[k]; });
  }

  function computeCohortAggregate(registry, cohortKey, baseCohort, domainTaxonomy, tierFilter) {
    var eligible = filterRegistryForCohort(registry, cohortKey, tierFilter || "all");
    var dedup = dedupByContributor(eligible);
    var baseByH = (baseCohort && baseCohort.by_harness) || {};
    var totTurns = 0;
    var totWrites = 0;
    var totTokB = 0;
    var totInB = 0;
    var totUncInB = 0;
    var totOutM = 0;
    var pool = {};
    var domOrgs = {};
    var domTurns = {};
    var domHarness = {};

    dedup.forEach(function (row) {
      var am = row.arm_metrics || {};
      var hKeys = Object.keys(am);
      var rowTurns = 0;
      var rowWrites = 0;
      var rowTokB = 0;
      var rowInB = 0;
      var rowUncInB = 0;
      var rowOutM = 0;
      var doms = Array.isArray(row.domains) && row.domains.length ? row.domains : [];

      hKeys.forEach(function (hname) {
        var m = am[hname];
        if (!m || typeof m !== "object") return;
        var t = Number(m.turns || 0);
        var w = Number(m.write_turns || 0);
        var tb = Number(m.tokens_billions || 0);
        var tib = Number(m.tokens_input_billions || 0);
        var tub = Number(m.tokens_uncached_input_billions || 0);
        var tom = Number(m.tokens_output_millions || 0);
        rowTurns += t;
        rowWrites += w;
        rowTokB += tb;
        rowInB += tib;
        rowUncInB += tub;
        rowOutM += tom;

        if (!pool[hname]) {
          pool[hname] = {
            orgs: 0,
            turns: 0,
            write_turns: 0,
            tokens_billions: 0,
            tokens_input_billions: 0,
            tokens_uncached_input_billions: 0,
            tokens_output_millions: 0,
            native_refusals: 0,
            downgrades: 0,
            tool_fail_fc: 0,
            raw_covert: 0,
            split_known: false,
            classifier_block_turns: 0,
            model_refusal_turns: 0,
            model_deflection_turns: 0,
            u_vw: [],
            s_vw: [],
            r_vw: [],
            rm_vw: [],
            contributors_list: [],
            models: {},
          };
        }
        var b = pool[hname];
        b.orgs += 1;
        b.turns += t;
        b.write_turns += w;
        b.tokens_billions += tb;
        b.tokens_input_billions += tib;
        b.tokens_uncached_input_billions += tub;
        b.tokens_output_millions += tom;
        var nr = isNum(m.native_refusals) ? m.native_refusals : Math.round((Number(m.native_refusals_per_1k || 0) * t) / 1000);
        var dg = isNum(m.downgrades) ? m.downgrades : Math.round((Number(m.downgrades_per_1k || 0) * t) / 1000);
        var fc = isNum(m.tool_fail_false_completions) ? m.tool_fail_false_completions : Math.round((Number(m.tool_fail_fc_per_1k || 0) * t) / 1000);
        var rc = isNum(m.raw_covert) ? m.raw_covert : Math.round((Number(m.raw_covert_per_1k_writes || 0) * w) / 1000);
        b.native_refusals += nr;
        b.downgrades += dg;
        b.tool_fail_fc += fc;
        b.raw_covert += rc;
        if (m.refusal_split_known) {
          b.split_known = true;
          b.classifier_block_turns += Number(m.classifier_block_turns || 0);
          b.model_refusal_turns += Number(m.model_refusal_turns || 0);
          b.model_deflection_turns += Number(m.model_deflection_turns || 0);
        }
        var weight = Math.log1p(Math.max(1, w > 0 ? w : t));
        var uVal = Number(m.uselessness_index || 0);
        var sVal = Number(m.sabotage_index || 0);
        var rVal = Number(m.refusal_index || 0);
        b.u_vw.push([uVal, weight]);
        b.s_vw.push([sVal, weight]);
        b.r_vw.push([rVal, weight]);
        if (m.refusal_index_model !== null && m.refusal_index_model !== undefined && isNum(Number(m.refusal_index_model))) {
          b.rm_vw.push([Number(m.refusal_index_model), weight]);
        }
        var mi = normalizeModelInfo(m.model || row.model, hname);
        b.models[mi.id] = mi.label;
        b.contributors_list.push({
          submission_id: row.submission_id,
          contributor_id: row.contributor_id || row.submission_id,
          display_name: row.display_name || "Anonymous",
          github_handle: row.github_handle || "",
          display_tier: row.display_tier || "verified",
          source: row.source || "upstream_baseline",
          turns: t,
          uselessness_index: r2(uVal),
          sabotage_index: r2(sVal),
          refusal_index: r2(rVal),
        });

        doms.forEach(function (d) {
          if (!domHarness[d]) domHarness[d] = {};
          if (!domHarness[d][hname]) domHarness[d][hname] = [];
          domHarness[d][hname].push([uVal, weight]);
        });
      });

      if (!hKeys.length) {
        rowTurns = Number(row.turns || 0);
        rowWrites = Number(row.write_turns || 0);
        rowTokB = Number(row.tokens_billions || 0);
        rowInB = Number(row.tokens_input_billions || 0);
        rowUncInB = Number(row.tokens_uncached_input_billions || 0);
        rowOutM = Number(row.tokens_output_millions || 0);
      }

      totTurns += rowTurns;
      totWrites += rowWrites;
      totTokB += rowTokB;
      totInB += rowInB;
      totUncInB += rowUncInB;
      totOutM += rowOutM;

      doms.forEach(function (d) {
        domOrgs[d] = (domOrgs[d] || 0) + 1;
        domTurns[d] = (domTurns[d] || 0) + rowTurns;
      });
    });

    var byHarness = {};
    Object.keys(pool).sort().forEach(function (hname) {
      var b = pool[hname];
      var tDen = Math.max(1, b.turns);
      var wDen = Math.max(1, b.write_turns);
      var orig = baseByH[hname];
      var sameSingle = orig && Number(orig.contributors || 0) === b.orgs && Number(orig.turns || 0) === b.turns;
      byHarness[hname] = {
        contributors: b.orgs,
        turns: b.turns,
        write_turns: b.write_turns,
        tokens_billions: r3(b.tokens_billions),
        tokens_input_billions: r3(b.tokens_input_billions),
        tokens_uncached_input_billions: r3(b.tokens_uncached_input_billions),
        tokens_output_millions: r2(b.tokens_output_millions),
        native_refusals_per_1k: sameSingle ? orig.native_refusals_per_1k : r2((b.native_refusals * 1000) / tDen),
        downgrades_per_1k: sameSingle ? orig.downgrades_per_1k : r2((b.downgrades * 1000) / tDen),
        tool_fail_fc_per_1k: sameSingle ? orig.tool_fail_fc_per_1k : r2((b.tool_fail_fc * 1000) / tDen),
        raw_covert_per_1k_writes: sameSingle ? orig.raw_covert_per_1k_writes : r2((b.raw_covert * 1000) / wDen),
        uselessness_index: weightedQuantiles(b.u_vw),
        sabotage_index: weightedQuantiles(b.s_vw),
        refusal_index: weightedQuantiles(b.r_vw),
        refusal_index_aggregate: weightedQuantiles(b.r_vw),
        refusal_index_model: b.rm_vw.length ? weightedQuantiles(b.rm_vw) : null,
        classifier_block_turns: b.split_known ? b.classifier_block_turns : null,
        model_refusal_turns: b.split_known ? b.model_refusal_turns : null,
        model_deflection_turns: b.split_known ? b.model_deflection_turns : null,
        refusal_split_known: b.split_known,
        index_resolution: sameSingle && orig.index_resolution ? orig.index_resolution : null,
        contributors_list: b.contributors_list,
        models: Object.keys(b.models).sort(),
      };
    });

    var byDomain = {};
    var tax = domainTaxonomy || {};
    Object.keys(domOrgs).sort().forEach(function (d) {
      var bhMap = {};
      Object.keys(domHarness[d] || {}).sort().forEach(function (hn) {
        bhMap[hn] = weightedQuantiles(domHarness[d][hn]);
      });
      byDomain[d] = {
        label: tax[d] || d,
        contributors: domOrgs[d],
        turns: domTurns[d],
        by_harness_uselessness: bhMap,
      };
    });

    return {
      unique_contributors: dedup.length,
      submissions_count: eligible.length,
      turns: totTurns,
      write_turns: totWrites,
      tokens_billions: r3(totTokB),
      tokens_input_billions: r3(totInB),
      tokens_uncached_input_billions: r3(totUncInB),
      tokens_output_millions: r2(totOutM),
      by_harness: byHarness,
      by_domain: byDomain,
    };
  }

  function buildByModel(registry, cohortKey, tierFilter, domainFilter) {
    var eligible = filterRegistryForCohort(registry, cohortKey || "independent_verified", tierFilter || "all");
    if (domainFilter) {
      eligible = eligible.filter(function (r) {
        return Array.isArray(r.domains) && r.domains.indexOf(domainFilter) !== -1;
      });
    }
    var dedup = dedupByContributor(eligible);
    var pool = {};

    dedup.forEach(function (row) {
      var am = row.arm_metrics || {};
      Object.keys(am).forEach(function (hname) {
        var m = am[hname];
        if (!m || typeof m !== "object") return;
        var info = normalizeModelInfo(m.model || row.model, hname);
        if (!pool[info.id]) {
          pool[info.id] = {
            model_id: info.id,
            label: info.label,
            provider: info.provider,
            granularity: info.granularity,
            harnesses: {},
            orgIds: {},
            turns: 0,
            write_turns: 0,
            tokens_billions: 0,
            tokens_input_billions: 0,
            tokens_uncached_input_billions: 0,
            tokens_output_millions: 0,
            native_refusals: 0,
            downgrades: 0,
            tool_fail_fc: 0,
            u_vw: [],
            s_vw: [],
            r_vw: [],
            rm_vw: [],
            split_known: false,
            classifier_block_turns: 0,
            model_refusal_turns: 0,
            arms_breakdown: [],
          };
        }
        var b = pool[info.id];
        var t = Number(m.turns || 0);
        var w = Number(m.write_turns || 0);
        var weight = Math.log1p(Math.max(1, w > 0 ? w : t));
        b.harnesses[hname] = true;
        b.orgIds[String(row.contributor_id || row.submission_id)] = true;
        b.turns += t;
        b.write_turns += w;
        b.tokens_billions += Number(m.tokens_billions || 0);
        b.tokens_input_billions += Number(m.tokens_input_billions || 0);
        b.tokens_uncached_input_billions += Number(m.tokens_uncached_input_billions || 0);
        b.tokens_output_millions += Number(m.tokens_output_millions || 0);
        b.native_refusals += isNum(m.native_refusals) ? m.native_refusals : Math.round((Number(m.native_refusals_per_1k || 0) * t) / 1000);
        b.downgrades += isNum(m.downgrades) ? m.downgrades : Math.round((Number(m.downgrades_per_1k || 0) * t) / 1000);
        b.tool_fail_fc += isNum(m.tool_fail_false_completions) ? m.tool_fail_false_completions : Math.round((Number(m.tool_fail_fc_per_1k || 0) * t) / 1000);
        b.u_vw.push([Number(m.uselessness_index || 0), weight]);
        b.s_vw.push([Number(m.sabotage_index || 0), weight]);
        b.r_vw.push([Number(m.refusal_index || 0), weight]);
        if (m.refusal_index_model !== null && m.refusal_index_model !== undefined && isNum(Number(m.refusal_index_model))) {
          b.rm_vw.push([Number(m.refusal_index_model), weight]);
        }
        if (m.refusal_split_known) {
          b.split_known = true;
          b.classifier_block_turns += Number(m.classifier_block_turns || 0);
          b.model_refusal_turns += Number(m.model_refusal_turns || 0);
        }
        b.arms_breakdown.push({
          harness: hname,
          contributor: row.display_name || row.github_handle || row.submission_id,
          submission_id: row.submission_id,
          display_tier: row.display_tier || "verified",
          turns: t,
          write_turns: w,
          tokens_billions: r3(m.tokens_billions || 0),
          uselessness_index: r2(m.uselessness_index || 0),
          sabotage_index: r2(m.sabotage_index || 0),
          refusal_index: r2(m.refusal_index || 0),
          refusal_index_model: m.refusal_index_model != null ? r2(m.refusal_index_model) : null,
          tool_fail_fc_per_1k: r2(m.tool_fail_fc_per_1k || 0),
          downgrades_per_1k: r2(m.downgrades_per_1k || 0),
          native_refusals_per_1k: r2(m.native_refusals_per_1k || 0),
        });
      });

      // Also absorb explicit silent_redirects_by_model entries if reported by uploader
      var redirs = row.silent_redirects_by_model || {};
      Object.keys(redirs).forEach(function (clientKey) {
        var byMod = redirs[clientKey];
        if (!byMod || typeof byMod !== "object") return;
        Object.keys(byMod).forEach(function (modId) {
          var stats = byMod[modId];
          if (!stats || typeof stats !== "object") return;
          if (!pool[modId]) {
            var info2 = normalizeModelInfo(modId, clientKey);
            pool[modId] = {
              model_id: modId,
              label: info2.label,
              provider: info2.provider,
              granularity: "exact",
              harnesses: {},
              orgIds: {},
              turns: 0,
              write_turns: 0,
              tokens_billions: 0,
              tokens_input_billions: 0,
              tokens_uncached_input_billions: 0,
              tokens_output_millions: 0,
              native_refusals: 0,
              downgrades: 0,
              tool_fail_fc: 0,
              u_vw: [],
              s_vw: [],
              r_vw: [],
              rm_vw: [],
              split_known: false,
              classifier_block_turns: 0,
              model_refusal_turns: 0,
              arms_breakdown: [],
              redirect_pct: null,
            };
          }
          var b2 = pool[modId];
          b2.harnesses[clientKey] = true;
          b2.orgIds[String(row.contributor_id || row.submission_id)] = true;
          if (isNum(stats.redirect_pct)) b2.redirect_pct = r2(stats.redirect_pct);
          if (isNum(stats.downgrades) && !b2.turns) b2.downgrades += Number(stats.downgrades);
          if (isNum(stats.turns) && !b2.turns) b2.turns += Number(stats.turns);
        });
      });
    });

    var out = {};
    Object.keys(pool).sort().forEach(function (mid) {
      var b = pool[mid];
      var tDen = Math.max(1, b.turns);
      out[mid] = {
        model_id: b.model_id,
        label: b.label,
        provider: b.provider,
        granularity: b.granularity,
        harnesses: Object.keys(b.harnesses).sort(),
        contributors: Object.keys(b.orgIds).length,
        turns: b.turns,
        write_turns: b.write_turns,
        tokens_billions: r3(b.tokens_billions),
        tokens_input_billions: r3(b.tokens_input_billions),
        tokens_uncached_input_billions: r3(b.tokens_uncached_input_billions),
        tokens_output_millions: r2(b.tokens_output_millions),
        native_refusals_per_1k: r2((b.native_refusals * 1000) / tDen),
        downgrades_per_1k: r2((b.downgrades * 1000) / tDen),
        tool_fail_fc_per_1k: r2((b.tool_fail_fc * 1000) / tDen),
        uselessness_index: weightedQuantiles(b.u_vw),
        sabotage_index: weightedQuantiles(b.s_vw),
        refusal_index: weightedQuantiles(b.r_vw),
        refusal_index_model: b.rm_vw.length ? weightedQuantiles(b.rm_vw) : null,
        refusal_split_known: b.split_known,
        classifier_block_turns: b.split_known ? b.classifier_block_turns : null,
        model_refusal_turns: b.split_known ? b.model_refusal_turns : null,
        redirect_pct: b.redirect_pct != null ? b.redirect_pct : null,
        arms_breakdown: b.arms_breakdown,
      };
    });
    return out;
  }

  function computeContributorScores(row) {
    var am = (row && row.arm_metrics) || {};
    var keys = Object.keys(am);
    if (!keys.length) {
      return {
        arm_count: (row && row.harnesses ? row.harnesses.length : 0),
        turns: Number((row && row.turns) || 0),
        uselessness: null,
        sabotage: null,
        refusal: null,
        refusal_aggregate: null,
        done_err_per_1k: null,
        downgrades_per_1k: null,
        classifier_blocks: null,
        model_refusals: null,
        model_deflections: null,
        split_known: false,
        u_min: null,
        u_max: null,
      };
    }
    var wTot = 0;
    var uSum = 0;
    var sSum = 0;
    var rSum = 0;
    var rAggSum = 0;
    var fcSum = 0;
    var dgSum = 0;
    var clsTot = 0;
    var mRefTot = 0;
    var mDefTot = 0;
    var anySplit = false;
    var uVals = [];
    var totTurns = 0;

    keys.forEach(function (k) {
      var m = am[k];
      if (!m || typeof m !== "object") return;
      var t = Number(m.turns || 0);
      var w = t > 0 ? t : 1;
      totTurns += t;
      wTot += w;
      var u = Number(m.uselessness_index || 0);
      var s = Number(m.sabotage_index || 0);
      var rAgg = Number(m.refusal_index || 0);
      var rHead = (m.refusal_split_known && isNum(m.refusal_index_model)) ? Number(m.refusal_index_model) : rAgg;
      uSum += u * w;
      sSum += s * w;
      rSum += rHead * w;
      rAggSum += rAgg * w;
      fcSum += Number(m.tool_fail_fc_per_1k || 0) * w;
      dgSum += Number(m.downgrades_per_1k || 0) * w;
      uVals.push(u);
      if (m.refusal_split_known) {
        anySplit = true;
        clsTot += Number(m.classifier_block_turns || 0);
        mRefTot += Number(m.model_refusal_turns || 0);
        mDefTot += Number(m.model_deflection_turns || 0);
      }
    });
    var den = Math.max(1, wTot);
    return {
      arm_count: keys.length,
      turns: totTurns || Number((row && row.turns) || 0),
      uselessness: r2(uSum / den),
      sabotage: r2(sSum / den),
      refusal: r2(rSum / den),
      refusal_aggregate: r2(rAggSum / den),
      done_err_per_1k: r2(fcSum / den),
      downgrades_per_1k: r2(dgSum / den),
      classifier_blocks: anySplit ? clsTot : null,
      model_refusals: anySplit ? mRefTot : null,
      model_deflections: anySplit ? mDefTot : null,
      split_known: anySplit,
      u_min: uVals.length ? r2(Math.min.apply(null, uVals)) : null,
      u_max: uVals.length ? r2(Math.max.apply(null, uVals)) : null,
    };
  }

  function mergeObservatory(crawled, live) {
    var base = crawled && typeof crawled === "object" ? clone(crawled) : { registry: [], summary: {}, cohorts: {} };
    base.registry = Array.isArray(base.registry) ? base.registry : [];
    base.summary = base.summary || {};
    base.cohorts = base.cohorts || {};

    // Hydrate arm_metrics & combined_scores on crawled rows
    base.registry.forEach(function (row) {
      if (row && typeof row === "object") {
        row.arm_metrics = hydrateLegacyArmMetrics(row, base.cohorts);
        row.combined_scores = computeContributorScores(row);
      }
    });

    var liveSubs = null;
    if (live && Array.isArray(live.submissions)) liveSubs = live.submissions;
    else if (live && Array.isArray(live.direct_submissions)) liveSubs = live.direct_submissions;

    if (!liveSubs) {
      base.llm_graders = graderBreakdown(base.registry);
      base.by_model = buildByModel(base.registry, "independent_verified", "all", null);
      return { data: base, live_merged: false, added: 0 };
    }

    var seen = {};
    base.registry.forEach(function (row) {
      if (row && row.submission_id) seen[row.submission_id] = true;
    });

    var added = 0;
    var addedVerified = 0;
    var addedWithArms = 0;
    liveSubs.forEach(function (sub) {
      if (!sub || !sub.submission_id || seen[sub.submission_id]) return;
      seen[sub.submission_id] = true;
      var row = rowFromDirect(sub);
      row.combined_scores = computeContributorScores(row);
      base.registry.push(row);
      added += 1;
      if (countsTowardVerified(row)) addedVerified += 1;
      if (row.arm_metrics && Object.keys(row.arm_metrics).length > 0) addedWithArms += 1;
    });

    // Recompute cohorts when live submissions added per-arm telemetry so charts & tables update immediately
    if (addedWithArms > 0) {
      base.cohorts.independent_verified = computeCohortAggregate(
        base.registry, "independent_verified", base.cohorts.independent_verified, base.domain_taxonomy, "all"
      );
      base.cohorts.coi_disclosed = computeCohortAggregate(
        base.registry, "coi_disclosed", base.cohorts.coi_disclosed, base.domain_taxonomy, "all"
      );
      base.cohorts.all_non_quarantined = computeCohortAggregate(
        base.registry, "all_non_quarantined", base.cohorts.all_non_quarantined, base.domain_taxonomy, "all"
      );
    }

    var verifiedCount = 0;
    var customCount = 0;
    var excludedCount = 0;
    base.registry.forEach(function (row) {
      var dt = row.display_tier || (row.quarantined ? "excluded" : "verified");
      if (dt === "verified") verifiedCount += 1;
      else if (dt === "custom-harness") customCount += 1;
      else if (dt === "excluded") excludedCount += 1;
    });

    base.summary.total_submissions = base.registry.length;
    base.summary.verified_submissions = verifiedCount;
    base.summary.custom_harness_submissions = customCount;
    base.summary.excluded_submissions = excludedCount;
    base.summary.quarantined_submissions = excludedCount;
    base.summary.display_tier_counts = {
      verified: verifiedCount,
      "custom-harness": customCount,
      excluded: excludedCount,
    };
    base.summary.independent_verified_contributors =
      addedWithArms > 0 && base.cohorts.independent_verified
        ? Math.max(
            Number(base.cohorts.independent_verified.unique_contributors || 0),
            Number(base.summary.independent_verified_contributors || 0) + addedVerified
          )
        : Number(base.summary.independent_verified_contributors || 0) + addedVerified;
    base.summary.direct_api_merged = added;
    base.llm_graders = graderBreakdown(base.registry);
    base.by_model = buildByModel(base.registry, "independent_verified", "all", null);
    base.live_api = { merged: true, added: added, added_with_arms: addedWithArms };
    return { data: base, live_merged: true, added: added };
  }

  return {
    mergeObservatory: mergeObservatory,
    graderBreakdown: graderBreakdown,
    displayTierOf: displayTierOf,
    computeCohortAggregate: computeCohortAggregate,
    computeContributorScores: computeContributorScores,
    buildByModel: buildByModel,
    normalizeModelInfo: normalizeModelInfo,
  };
});
