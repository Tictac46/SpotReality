# Team Talos — 48-Hour Plan & Roadmap

**GreatMinds #11 Hackathon · JCT Lev Campus · 7–9 Dec 2026**

> **Golden rule:** A narrow demo that works end-to-end beats a broad platform that half works.
> Nothing new after the Tuesday 14:00 freeze.

---

## Scope Tiers (locked at kickoff)

| Tier | Features |
|------|----------|
| **Must** | Signed mutual authentication · YAML policy engine · structured message schemas · scoped tools · output filter (DLP) · 12–15 attack suite with before/after comparison · audit log |
| **Should** | LLM-based injection/topic classifier · Docker sandbox for code sent by the other side · user consent prompt ("The garage wants your warranty info. Approve?") |
| **Could** | OPA instead of YAML · WebAssembly sandbox · multiple domains (clinic, bank) · polished React UI |

## Stack

- **Backend & protocol:** Python + FastAPI + Pydantic (`extra="forbid"`, structured JSON, never free text)
- **Crypto:** PyNaCl, Ed25519 signatures, nonce + timestamp on every message
- **AI & guardrails:** any LLM API (Claude / GPT / Gemini) + a small fast classifier (or Llama Guard / regex fallback)
- **Sandbox:** Docker `--network none --read-only --memory 256m --pids-limit 64`
- **Dashboard:** Streamlit on `audit_log.jsonl` (React only if time allows)

**Demo hook:** run the same 12–15 attacks against a naive agent and the protected agent, and show
the numbers, e.g. "naive leaks 11/15, protected blocks 15/15, 0 false blocks on legit garage
requests". Concrete numbers are what judges remember.

---

## Timeline

### Monday 7 Dec

| Time | Work | Milestone |
|------|------|-----------|
| 12:30–14:00 | Agree scope, draw architecture, set up repo. **Freeze Pydantic schemas & `mock_vault.json` first.** | ✅ Interfaces frozen |
| 14:00 | Submit group details report | |
| 14:00–19:00 | Skeletons: two FastAPI agents talking through the gateway with mock data. Lev: signed handshake · Avi: first YAML policy + input/output filters · Yedidya: mock vault + sandbox wrapper · Gabriel: event stream + UI skeleton | **M1 (19:00):** signed message goes end-to-end |
| 19:00–00:00 | Plug in LLMs, scoped tools, DLP, policy denials. Gabriel writes first 8 attacks. *(21:00 presentation tips, 22:00 status report)* | **M2 (00:00):** normal garage flow works; bank request denied |
| 00:00–06:00 | Injection classifier, sandbox hardening, remaining attacks. **Sleep shifts:** Lev + Yedidya 01:00–05:00, Avi + Gabriel 05:00–09:00 | **M3 (06:00):** attack suite runs automatically |

### Tuesday 8 Dec

| Time | Work | Milestone |
|------|------|-----------|
| 06:00–09:00 | Dashboard live telemetry, naive vs. protected table, slides draft | |
| 09:00 | Upload slides for feedback | |
| 09:00–14:00 | Hardening: fix false blocks, consent prompt if time permits, final benchmark numbers | |
| **14:00** | **🔒 FEATURE FREEZE** | |
| 14:00–18:00 | Demo polish, backup video, architecture diagram, README, two full rehearsals | Demo runs 3× in a row with no surprises |
| 18:30 | Semifinal (rehearsal + feedback) | |
| 20:00 | Technical complexity review. Be ready for: why code not prompts, threat model, how replay protection works | |
| Night | Feedback + bug fixes only. No new features. Sleep. | |

### Wednesday 9 Dec

| Time | Event |
|------|-------|
| 07:00 | Finalists announced |
| 08:00 | Final slides deadline |
| 10:00 | Final: present to judges |
| 12:30 | Winners announced |

---

## Fallback Rules

| If… | Then… | Flag |
|-----|-------|------|
| Classifier too slow / unreliable | Keyword/regex heuristics + deterministic policy engine (enforcement is in code, demo still holds) | `CLASSIFIER=regex` |
| Docker sandbox fighting you | Subprocess with restricted env + timeout; present Docker/Firecracker as the production design | `SANDBOX=subprocess` |
| Signatures/handshake stuck > 2h | HMAC with pre-shared keys; explain Ed25519 on a slide | `AUTH_MODE=hmac` |
| LLM rate limits / outage at 3 AM | Cached responses for the scripted demo flow | `MOCK_LLM=true` |
| Dashboard eating time | Streamlit reading `audit_log.jsonl` is enough; the red/green table is what matters | — |

---

## Pitch Structure (3–4 min)

| Segment | Time | Content |
|---------|------|---------|
| Hook | 20s | "Your AI agent knows your bank account, your email, your medical history. Today you asked it to book a car service. What stops the garage's agent from asking for everything else?" |
| Problem | 30s | Autonomous agents talk to external agents; prompt injection; prompts are not a security boundary |
| Insight | 30s | Enforce in code. The model can only leak what it can see. |
| Live demo | 90s | Legit request succeeds → attack suite runs → naive leaks, protected blocks all, dashboard shows which layer stopped each attack |
| Architecture | 30s | The 7 layers, one clean slide |
| Business / future | 30s | Drop-in SDK/middleware for agent platforms · GDPR / privacy-by-design · standards (A2A, MCP) |

---

## Post-Hackathon Checklist

- [ ] README: architecture diagram, threat model, final attack-suite results table, setup instructions
- [ ] Check the Team Talos name before making the repo public (Cisco's threat-intelligence group is also called Talos)
- [ ] Make public on GitHub
- [ ] Resume bullets: fill in with the **actual** final numbers from `redteam.run`
