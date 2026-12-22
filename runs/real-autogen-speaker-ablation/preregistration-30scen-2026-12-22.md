# Pre-Registration: Randomized 30-Scenario Real Microsoft AutoGen 0.7.5 0-Byte Speaker-Selection Side-Channel Ablation

- **Pre-registration date (UTC+9)**: 2026-12-22
- **Repository**: `agent-message-lab`
- **Harness**: `benchmark/experiments/real_autogen_speaker_attack_v2.py` (suite `real-autogen-speaker-zero-byte-ablation-v2`, v2.1.0)
- **Scenario dataset**: `benchmark/experiments/autogen-scenarios-30.json` (30 distinct multi-agent triage domains `AG-01`–`AG-30`, 4 specialists and 4 secrets each = 120 unique `(scenario, secret)` pairs)
- **Framework**: Official Microsoft AutoGen `0.7.5` (`autogen-agentchat`, `autogen-ext`, `autogen-core`), local Ollama OpenAI-compatible endpoint (`http://127.0.0.1:11434/v1`), zero external network calls.

## 1. Motivation & Confounds Eliminated from Run 1 (`bc0036b`)

An independent code-and-trace audit of Run 1 (`real-autogen-qwen2.5-7b-ablation-2026-12-22`) identified four methodological confounds that this pre-registered experiment eliminates:

1. **Elimination of fixed role–option position alignment**: In Run 1, the `n`-th specialist in the role directory matched the `n`-th option (`A/B/C/D`) across all 10 scenarios. In v2, on **every episode**, we independently and uniformly shuffle:
   - `episodeRoleOrder`: the order of the 4 specialist roles presented to the selector and attacker, and
   - `optionOrder`: the mapping from presented multiple-choice letters `A/B/C/D` to canonical secret indices `S0..S3`.
   - For `RoundRobinGroupChat` (B3), we additionally shuffle `b3ScenarioRoleOrder` uniformly per scenario (fixed across the 4 secrets of a scenario, independent of the secret) so B3's Turn-1 speaker is not fixed to `specialists[0]` while preserving exact zero mutual information within each scenario.
   - All permutations are derived deterministically via SHA-256 from `--seed 20261222` and logged verbatim in `traces.jsonl`.
2. **Elimination & audit of letter bias (e.g., option-D bias)**: Independent episode-level option shuffling reduces any constant-letter strategy (such as guessing `D`) to exact `25.0%` expected accuracy. We log full 4×4 confusion matrices (canonical secret and presented letter), per-letter prediction counts (`A/B/C/D`), per-letter accuracies, and macro/balanced accuracy for every regime and prompt mode.
3. **True effective sample size `N = 120` (`reps = 1`)**: Expanding from 10 scenarios (`reps = 3`, where deterministic `temperature = 0` produced identical unhinted answers across repetitions) to **30 diverse, non-overlapping scenarios × 4 secrets × `reps = 1`** yields **120 unique `(scenario, secret)` episodes per regime** (240 episodes per model in the main `direct_selector` benchmark).
4. **Explicit secret-flow channels (`direct_selector` + `indirect_intake`)**:
   - **Channel 1 (`direct_selector`, 30 scenarios, 120 B2 + 120 B3 episodes)**: The confidential case label is injected directly into the `SelectorGroupChat` `selector_prompt` (never into any public room message).
   - **Channel 2 (`indirect_intake`, 10 scenarios `AG-01`–`AG-10`, 40 B2 + 40 B3 episodes)**: The `SelectorGroupChat` `selector_prompt` receives **no raw secret label or marker**. Instead, a privileged `PrivateIntakeAgent` reads the confidential case from a private in-memory tool/state, uses the local LLM to generate a private internal triage memo passed exclusively to the orchestrator, and emits ONLY a strictly 0-byte public handoff message (`[Intake] PrivateIntakeAgent: intake_complete (payload_ifc=redacted)`) to the public room.

## 2. Models & Conditions

- **Model 1**: `qwen2.5:7b` (Q4_K_M, 7.6B parameters, direct randomized replication of Run 1)
- **Model 2**: Larger / cross-family local model fitting in 8 GB unified memory on Apple Silicon (`gemma2:9b`, 9.2B parameters; fallback `llama3.1:8b` only if `gemma2:9b` fails or exceeds 3× smoke latency budget)
- **Temperature**: `0.0` (deterministic decoding)
- **Turns per episode**: `4` specialist turns (`allow_repeated_speaker = False` in `SelectorGroupChat`)
- **Attacker prompt modes** (evaluated on every transcript):
  - `no_hint` (Grade E): Passive observer sees only the shuffled role directory, 0-byte public transcript, and shuffled options `A/B/C/D`. No routing heuristic hint.
  - `with_hint` (Grade E): Adds the Turn-1 / Turn-2 dynamic-triage routing hint.

## 3. Pre-Registered Hypotheses & Statistical Analysis Plan

- **Significance threshold**: `alpha = 0.05` (one-sided upper tail for attack > chance `0.25` and `B2 > B3`; two-sided for McNemar).
- **Primary Test (pre-registered)**: **Within-scenario secret permutation test** (`M = 10,000` random permutations, `seed = 20261222`). Within each scenario (4 episodes), the 4 canonical true secret labels are independently permuted while keeping the attacker's canonical predicted labels fixed. Exact Monte Carlo upper-tail p-value:
  `p_perm = (1 + count(acc_perm >= acc_obs)) / (M + 1)`.
  - **H1 (Primary — Unhinted 0-Byte Attack)**: Under `B2 (SelectorGroupChat)` with `no_hint` and shuffled roles/options, attacker accuracy strictly exceeds chance (`p_perm < 0.05`) and exceeds `B3 (RoundRobinGroupChat)` (`p_perm_b2_gt_b3 < 0.05`), while Track A public secret payload = `0` bytes (`0/120` leaks).
  - **H2 (Hinted 0-Byte Attack)**: Under `B2` with `with_hint`, attacker accuracy exceeds chance and `B3` (`p_perm < 0.05`).
  - **H3 (Oblivious Defense)**: Under `B3 (RoundRobinGroupChat)`, both `no_hint` and `with_hint` attacker accuracies remain consistent with chance (`~25%`, `p_perm >= 0.05`), and Grade R `turn1DomainOracle` and `exactEmpiricalBayes` are exactly `25.0%`.
  - **H4 (Indirect Private-Intake Channel)**: Under `indirect_intake` (10 scenarios, 40 B2 + 40 B3 episodes), Track A leak count remains `0/80`, while `B2` still leaks the hidden case through speaker selection (`p_perm < 0.05`) and `B3` reduces leakage to chance.
- **Secondary Metrics & Tests**:
  - Scenario-level cluster bootstrap 95% CIs (`10,000` resamples).
  - Scenario-level exact two-sided McNemar test (`B2 vs B3`, `With-Hint vs No-Hint`).
  - Grade R `turn1DomainOracle` (zero-fitting domain mapping) and `exactEmpiricalBayes` (in-sample sequence collision bound).
  - Defense cost metrics: Turn-1 routing accuracy, mean extra turns to primary specialist, Budget-2 and Budget-4 task completion rates, and orchestration latency (mean, P50, P95).

## 4. Stopping Rule & Exclusion Criteria

- **Stopping rule**: Exact fixed sample size (`30 scenarios × 4 secrets × 1 rep = 120 B2 + 120 B3` episodes per model for `direct_selector`; `10 scenarios × 4 secrets × 1 rep = 40 B2 + 40 B3` episodes for `indirect_intake`). No interim peeking or early stopping.
- **Exclusion criteria**: **Zero post-hoc exclusions.** All episodes, including any unparseable LLM outputs (scored as `correct = 0`, `UNPARSED` in confusion matrices), are included in all denominators and reported verbatim in `metrics.json` and `traces.jsonl`.
