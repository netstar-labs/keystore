# Model selection: why Opus and Sonnet, not Fable for everything

*Written for: the repo owner and whoever presents this deck. Labels: [V] re-derived this session
from Claude Code's own model catalog and this repo's transcripts, [R] reported by a source without
independent re-derivation, [I] inferred.*

---

## Answer

**This repo never needed the most capable model, because nothing in it resisted the second-most
capable one.** [V] Claude Code's own model catalog ranks four tiers by capability and cost, and
`keystore` used exactly the two in the middle — Sonnet to draft the plan and run the audit;
Opus to build it. Fable, the tier above Opus, was never invoked,
and the evidence this repo already has (34 real defects found and fixed, mutation-kill rate
63.1%→90.9%, zero defects later traced to a reasoning gap) gives no reason it should have been.

| Model | Catalog description | Default effort | Used on this repo? |
|---|---|---|---|
| Haiku 5.5 | "Fastest for quick answers" | medium | **Never** |
| Sonnet 5.5 | "Most efficient for simpler tasks" | medium | **Yes** — drafted the plan, ran the audit, shipped v0.2.0/v0.2.1 |
| Opus 5.5 | "For complex work and everyday tasks" | medium | **Yes** — built v0.1.0 |
| Fable 5.1 | "For your toughest challenges" — *"the most capable model and draws down usage much faster than Opus"* | **high** | **Never** |

The ladder is capability **and** cost, in the same direction: each tier up buys more reasoning
depth at a materially higher token cost, and Fable's own in-product notice says so explicitly
about itself, not as a general caution attached to every model.

## What each model actually did here

[V], re-derived from the Claude Code transcripts and `git log` (full cross-check method in
[token-usage.md](token-usage.md)):

- **Sonnet drafted the plan** (no commits — the first commit in the repo's history lands after
  the next model switch) **and later, in a separate session, ran the audit and shipped
  v0.2.0/v0.2.1.** [R: repo owner, for who audited] The transcripts fit: that second session did
  almost all of its own delegation — 180 subagent invocations, 6,802 subagent turns, every one of
  them Sonnet — and the audit was built from delegated auditors, lenses and skeptics
  ([audit-plan.md](../audits/audit-plan.md)). [I] That shape — massive parallel fan-out of many
  small, independently-checkable tasks — is exactly what "efficient for simpler tasks" is for:
  once the audit is decomposed into one skeptic-verified finding per subagent call (the reasoning
  harness's own rule 2, "decompose at verification boundaries"), each individual call is narrow
  and well-specified, which is the shape a mid-tier model handles reliably and cheaply at volume.
- **Opus built it**: the whole of v0.1.0 from the plan, in a continuous session of roughly 23 hours
  that ran on past the tag, with almost no delegation (2 subagent files, 35 subagent turns total).
  Who wrote the audit's `fix/W1-*`/`fix/W2-*` commits is less certain: [token-usage.md](token-usage.md)
  gives them to Opus from a sample of eight commit hashes, but the audit plan assigns fixes to
  delegated fixers, and nearly all delegation was in the Sonnet session. [I] The shape of the build — one long,
  single-threaded chain holding the whole codebase in view, where an early design choice in the
  ring format or the agent constrains everything after it — is where the deeper, more expensive
  model earns its cost (rule 3, "find where the risk actually lives").
- **Fable and Haiku never ran** on this repo, in either session, in any subagent. [V] — confirmed
  by scanning every `model` field in both top-level sessions and all 182 subagent transcripts.

## Strengths and weaknesses, for this repo's kind of task

This repo is security-sensitive Go systems code — an encrypted keyring, a signing agent, a wire
format an attacker controls the input to — reviewed by an adversarial audit suite (A1–A7) that is
explicitly designed to be skeptical of its own findings before they become fixes.

| Model | Where it's strong here | Where it's weak here |
|---|---|---|
| **Haiku** | Fast, cheap answers to narrow, low-ambiguity questions (a lookup, a formatting check, confirming a flag's spelling). | [I] Not exercised on this repo, but by its own "fastest for quick answers" positioning, not the tier to trust with "is this crypto input-handling path safe" — the exact failure mode the reasoning harness exists to catch is fluent, confident, wrong answers, and that risk is highest at the cheapest tier. |
| **Sonnet** | Drafting the plan, then auditing the result: many small, independently-verifiable subagent tasks in parallel, plus merging and tagging the releases. Cost-efficient enough to run 180 subagents in one session. | [I] It audited here with a written protocol (A1–A7) that supplied the lenses and put a skeptic on every finding. This repo is no evidence for how it would do on an unscoped audit without one. |
| **Opus** | Sustained, single-threaded work over the whole codebase: the four-phase build from `build-prompt.md`, in one continuous run. | More expensive per turn than Sonnet for work that doesn't need the extra depth, such as narrow audit tasks that can each be checked on their own. |
| **Fable** | [R], from its own catalog notice: reserved for problems that resist Opus. | Costs materially more usage than Opus for the same task ("draws down usage much faster than Opus" — the product's own words); this repo's audit found everything it found — including a typed-nil signer bug caught only by mutation testing, not by any review pass — without ever needing it, which is the actual evidence against running it by default. |

## Correction

An earlier version of this page credited Sonnet with the four-phase build in one table, and Opus
with discovering the audit's defects. Both were wrong: **Sonnet drafted and audited, Opus built.**

## What this doesn't establish

- **Not a benchmark.** No controlled comparison ran Fable or Haiku against the same `keystore`
  tasks Opus and Sonnet actually did. The claim that Opus was "enough" is **inferred** from the
  audit's own outcome (34 real defects found, 63.1%→90.9% mutation-kill rate, nothing later found
  to be a model-capability gap), not from a side-by-side test.
- **Not a universal rule.** This is a Go keyring and signing agent: well-bounded, security-sensitive,
  with an explicit audit protocol already built for exactly this kind of layered review. A
  different repo's risk profile could tip the Sonnet/Opus/Fable balance differently — the reusable
  part of this analysis is the *method* (match reasoning depth to the risk in the task, per the
  account's own harness), not "always use Sonnet then Opus."
