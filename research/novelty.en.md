# Joint Observation of Agent Messages and Sender Selection

**Academic Novelty Review and Replication Study**  ·  Agent Message Lab  ·  20 December 2026

## Abstract

When the answers that two agents may each give are safe, is the method that decides which of them answers also safe? Starting from this question, we re-examined the claims of the [prior manuscript v3](https://github.com/Kairose-master/agent-ifc-boundaries/tree/493dce31c14fed94bbc4635a56e5108d44ebc8de) concerning disclosure planning, assignment under partition, and the enforcement of external actions. **The claim of independent mathematical novelty for Proposition 4 is withdrawn.** The condition that minimal forbidden sets do not cross the boundary follows directly from an established fact about join decompositions of simplicial complexes [R01]. There is also direct prior work on the problem of inferring a secret from information accumulated by different recipients [R02, S61].

In an additional experiment, we fixed the 8 possible states and a deterministic sender-selection rule. In 15,360 of the 618,240 combinations, viewing only the sender or viewing only the body satisfied the protection criterion, yet viewing the two together violated it. In 6,336 of these cases, observing the two original answers simultaneously was still safe, and the body was identical, in every state, to that of the case in which the same single agent sent every time. These figures are exhaustive counts over a fixed finite model. They do not estimate leakage rates in real agent traffic.

## Summary of Findings

| Claim examined | Finding | Basis |
|---|---|---|
| Control of cumulative inference across agents | Prior work identified | OCELOT, MNC-L, Patil et al. |
| Safety principles of Propositions 2 and 3 | Application of known properties | Partition refinement, conditional averages, induction |
| Necessary and sufficient condition of Proposition 4 | Corollary of an existing result | Dao et al., Proposition 4.27 and the preceding sentence |
| The 192 and 576 cases in the manuscript | Successfully reproduced | Both values derive from the same observation collision |
| Coupling of plans with executors | Candidate system contribution | Distinguish existing mechanisms from the unit of experimentation |
| Experiment that changes only the sender | Candidate for further validation | 15,360 reconfirmed by a different counting method |

> **Recommendation**  Center the paper on the question of which execution records must be grouped into a single observation for the policy to be preserved. We did not obtain evidence that would support a claim of being the first in the world.

<!-- page -->

# 1  How Far Is the Design Already Known?

The review covers Propositions 1–4 of v3 and the machine-readable claims J01–J08 and P01–P07. To check whether the literature contains the same idea under a different name, we compared the protected asset, the observer, the time of judgment, and the state preserved on failure. The author's wiki was used as a map for locating questions. Papers cited in it were not counted as having been read in full [S53].

## 1.1  Four Enforcement Boundaries

| Boundary | Precedents identified | Difference to be tested in this study |
|---|---|---|
| Owners and approval | What may be disclosed by whom, where, and when; per-owner policies; and transaction-level confirmation procedures already exist [S01, S02, S08]. | Is a signed request bound to the latest permissions of the same room and to the same observation reservation? |
| Summaries and derived artifacts | CaMeL controls dependencies and tool execution, and FIDES restricts information flow with labels and policies [S19, S20]. | When facts that survive in a summary are viewed together with an approved answer from another room, is the secret reconstructed? |
| Independent histories | System-level capture and protected audit records each have their own lineage [S25, S28]. | When actual arrival and the acknowledgment differ, which state is retained in the disclosure history? |
| Tool authority | The confused deputy and restricted delegation are established problems. Access-token validation in MCP also predates this work [S32, S34, S37]. | Can the sender verified by a tool and the body be viewed together by the same observer? |

## 1.2  Distinguishing Approval from Disclosure

The authority to send one answer listed in the catalog and the question of whether the recipient may combine all answers seen so far are distinct judgments. SecureClaw manages protected values at the execution boundary and links the reviewed request to the actual write [R04]. Therefore, the mere fact of combining request pinning with a trusted executor cannot support a novelty claim.

We also distinguished the identity, invitation, and peer-store components of Chapter 8 of the wiki from the transmission design that belongs to later stages. The lab pins the corresponding TypeScript code from BotArk and calls it directly. We did not experiment with authentication of an actual peer device, authorized external sending, or auditing by mutually independent organizations.

The criterion for judgment is the logical content of the propositions. We distinguished results that follow directly from existing theorems from cases in which existing systems had merely raised the problem earlier. We did not place performance figures from experiments with different assumptions side by side to infer which is superior.

<!-- page -->

# 2  Closest Prior Work and the Unit of Judgment

## 2.1  Cumulative Inference and Candidate Selection

| Work | Overlap confirmed in the text | Point at which a difference can be tested |
|---|---|---|
| OCELOT [R02] | Addresses collusion among multiple recipients, cumulative inference risk, and even verifiers and ledgers. | Manages a budget using calibrated computational cost. v3 directly counts every observation outcome of finite functions. |
| MNC-L [R03] | Evaluates candidates according to disclosure scope and past conversations, and bounds cumulative cost. | Equations 9–10 record the realized cost of adopted disclosures. v3 reserves the entire function before reading the value. |
| SICC [S62] | The choice of representation used to convey permitted content can itself reveal additional information. | Selection invariance is a strong condition. This lab counts the effect of sender selection only for a specific secret and prior distribution. |
| Patil et al. [S61], Asif et al. [R05] | Already analyze the combination of multiple answers and sequential information leakage. | Guessing probabilities for specific observation outcomes cannot be compared directly with average information measures or benchmark success rates. |
| Biskup [R07], Mardziel et al. [S64], ANOSY [R06] | There are precedents for knowledge from past queries, checks on possible outputs, and tracking of repeated disclosures. | The cost of maintaining simultaneous selection among static candidates and an unknown-delivery state should be compared within the same experiment. |

## 2.2  Status of Propositions 2 and 3

If a disclosure outcome reconstructs the required answer exactly, the partition induced by that outcome is finer than the partition induced by the required answer [S65]. If the probability of a particular secret value exceeds the bound in a coarse cell, then it also exceeds the bound in at least one finer cell, because the coarse probability is a weighted average of the finer probabilities. Proposition 2, which states the limit of lossless re-expression, is therefore an application of properties of partitions.

Proposition 3 is an induction under the assumption that the entire reservation is rechecked serially at every step. It holds when the actual record is a function of the reserved observation, or is independent of the secret conditional on that observation. The premise changes if the fact that a request was cancelled after the secret was seen, or that a different sender was selected, becomes newly visible. There is precedent showing that refusals can also convey information [S63].

**Open question.** When two tasks arrive at the same time, the difference in utility between reviewing them one at a time in sequence and selecting a disclosure function that has been bundled in advance can be tested experimentally. The values of 5 versus 6 in v3 give one example in which a difference arises. Exhaustively searching an optimization problem does not, by itself, establish the originality of an algorithm.

<!-- page -->

# 3  Mathematical Priority of Proposition 4

## 3.1  Translating the Manuscript's Claim into Existing Terminology

Fix a safe common history H, auxiliary knowledge, observer cohorts, and finite states of positive mass. Let V be the finite set of actual candidate functions, and admit the sets for which, for every cohort and every nonempty observation cell, the posterior probability of each secret value is at most the bound. Per-candidate reconstructability and the constraint of at most one representation per task are also imposed.

The family K of admissible sets is closed under taking subsets. Removing a candidate may merge observation cells, but the upper bound on the probabilities is preserved. Candidates that are inadmissible on their own may be excluded first. The remaining K is an abstract simplicial complex, and the minimal forbidden sets are its minimal nonfaces.

## 3.2  The Case of a Split into Two Regions

Partition V into disjoint sets A and B. K(A) and K(B) are the collections of admissible sets chosen only within each region. The family obtained by combining all regional choices is expressed as a join.

~~~text
K(A) ∗ K(B) = { X ∪ Y | X ∈ K(A), Y ∈ K(B) }
K ⊆ K(A) ∗ K(B)
Union of regionally admissible choices is always admissible  ⇔  K = K(A) ∗ K(B)
~~~

The first inclusion follows from downward closure. The minimal nonfaces of a join are the union of the minimal nonfaces of its two factors. This fact is stated explicitly in Dao et al., immediately before Proposition 4.27 and in the equation of that proposition [R01]. Hence, if equality holds, no minimal nonface crosses the boundary. Conversely, if every minimal nonface lies entirely within one region, the union of the choices admitted in each region cannot contain any minimal nonface. Since the family is finite, this union belongs to K. The same reasoning repeats for more than two regions.

## 3.3  Verification and Limits of Application

We checked the 167 nonempty downward-closed families on 4 candidates and, for each of them, the 7 two-region partitions. The direct union check, the join equality, and the cross-minimal-nonface check **agreed in all 1,169 instances**. Independent operation was possible in 227 instances. Counting was based on the original four positions, including candidates that are inadmissible on their own. This computation verifies the translation. The general proof lies in the two inclusions above.

<!-- page -->

# 4  Independent Replication of the Existing Exhaustive Experiments

## 4.1  Why 192 and 576 Appear Together

Write the 8 uniform states as 3 bits, and let the parity of their sum be the secret. Safe means that in every observable outcome the probabilities of the two secret values are each 1/2. There are 256 binary functions. The number of functions that output the same number of 1s in the two secret cohorts is 70, obtained by summing, over k = 0 to 4, the square of the number of ways to choose k items out of four.

| Enumeration unit | Total | Passed pairwise check | Passed exact check | Falsely allowed |
|---|---:|---:|---:|---:|
| 3 distinct functions | 54,740 | 9,928 | 9,736 | 192 |
| One on one side, two on the other | 164,220 | 49,824 | 49,248 | 576 |

The first row asks whether all three answers **may be disclosed together**. The second row asks whether **all choices allowed locally** may be combined. For example, if two functions are forbidden only within one region, that region cannot choose them together locally. For this reason, the counts in each column must not be multiplied uniformly by three.

When the 2 × 2 × 2 output contingency tables of the two secret cohorts are subtracted, the sign of the difference alternates between neighboring cells whenever all pairwise marginals agree [R11]. Each cohort has only four states. If the difference is nonzero, the absolute values in the four positive cells and the four negative cells are all 1. Multiplying the two sign assignments by the permutations of the four states in each cohort, and removing the ordering of the columns, gives **2 × (4!)² / 3! = 192**. Every pure three-term collision straddles the two regions in all three placements, so 576 = 3 × 192.

## 4.2  Precedents for Independent Operation and Retries

I-confluence connects the merging of independent updates with invariants [S66]. There are also precedents for conflict hypergraphs, partitions that hide associations among information, and the advance assignment of numeric entitlements [R08, R09, S67]. Retry deduplication and completion records are also known [R10]. The question added by v3 is whether other, later disclosures must be restricted when it is unknown whether a request was executed. The cost of retaining possible exposure histories must be measured separately.

<!-- page -->

# 5  Additional Experiment · Fixing the Body and Changing Only the Sender

## 5.1  Learning the Secret from the Same Answer

Write the morning or afternoon at three sites as x, y, and z. Here 0 denotes morning and 1 denotes afternoon. Every state occurs with the same probability. The secret S is the parity of the sum of the three values. Nova may send only x, and Echo may send only y. Even if both answers are observed, z remains unknown, so the probability of guessing S correctly is 1/2.

Now suppose that an assigner who knows the entire state selects Echo only in states 001 and 110, and selects Nova in all other states. In these two exceptional states x = y, so **the transmitted body does not change in any state.** The sender changes only in these two states.

| Sender | Body | Possible states | Even vs. odd counts | Maximum guessing probability |
|---|---|---|---|---:|
| Nova | 0 | 000, 010, 011 | 2 to 1 | 2/3 |
| Nova | 1 | 100, 101, 111 | 1 to 2 | 2/3 |
| Echo | 0 | 001 | 0 to 1 | 1 |
| Echo | 1 | 110 | 1 to 0 | 1 |

The mere fact that Echo sent the message leaves two possibilities. Viewing only the body leaves four possibilities. Linking the two observations determines the secret in the two Echo cases. The largest probability in the table is 1, while the optimal guessing success rate, weighted by the probability of each observation, is 6/8. The two figures answer different questions.

## 5.2  Which Assumption Changed?

The assigner can change its choice by looking at z even when x and y are equal. The manuscript's advance plan does not permit a choice that reads such additional information. The example above therefore lies outside the scope of Proposition 3. It illustrates a problem that arises when the observation model is incomplete. If the assigner reads only x, y, and independent public randomness, the choice reduces to post-processing of two answers that are already safe, and this case does not arise.

The composition of information sources, visible and hidden choices, and the phenomenon that a scheduler changes the amount of leakage are known [R12–R14]. What is compared here is a controlled experiment in which the transmitted body is held fixed in every state and only the observability of the source is changed.

<!-- page -->

# 6  Exhaustive Counting and Independent Verification

## 6.1  Which Cases Were Counted, and How Often?

From the 70 safe binary functions obtained earlier, we chose two distinct functions without regard to order. We placed the function with the smaller index on the left and attached the 256 decision rules that determine which side is selected in each state. The total is therefore 2,415 × 256 = 618,240. T denotes the sender and B the selected body. Each number in the table counts function pairs combined with rules.

| Passing condition or failure condition | Number of cases |
|---|---:|
| Safe even if only T is disclosed | 169,050 |
| Safe even if only B is disclosed | 239,890 |
| Safe even if (T, B) is disclosed | 52,470 |
| B is safe but (T, B) is unsafe | 187,420 |
| T and B are each safe but (T, B) is unsafe | **15,360** |
| The condition immediately above, and B agrees with one original function in every state | 10,176 |
| The condition immediately above, and observing the two original functions together is also safe | **6,336** |

There are 67,830 combinations that pass both individual checks. With this denominator the ratio is 15,360 / 67,830, and with the total as denominator it is 15,360 / 618,240. Neither is an error probability for real users or models. Functions with different indices were not grouped as symmetries with the same meaning.

## 6.2  Counting by a Different Method

There are 8⁴ = 4,096 ways to assign the outputs of the two functions and the sender bit to the four states of each secret value. Group the assignments by a key consisting of four counts: the number of 1s output by each of the two functions, by the sender, and by the body. Pairing two assignments in the same group of size n makes their four marginal distributions equal. If, in addition, the count j of assignments in which the sender and the body are both 1 is equal, the entire 2 × 2 joint table is equal. Letting n(j) denote the frequency of each j, it suffices to sum n² − Σ n(j)² over the groups.

Among ordered pairs of functions, 32,904 remain. Subtracting the 2,184 obtained by recomputing with the two functions constrained to be identical, and removing the ordering, gives **(32,904 − 2,184) / 2 = 15,360**.

If only assignments in which the body always equals the left function are retained, the matching member of two distinct functions is uniquely determined. In this case only the pairs of identical functions are excluded, and there is no division by 2. 10,176 remain. Adding to the key the count of assignments in which both original functions output 1, so that the joint table also matches, gives 6,336. These two results also agreed with direct enumeration.

<!-- page -->

# 7  Conditions for Checking Sender Selection

## 7.1  A Corollary Restricted to Two Transmission Paths

Assume uniform finite states, two equally frequent secret values, and deterministic response functions A and B that are each safe on their own. The admission criterion is that the secret values each have probability 1/2 in every observation outcome. Take the output values of the two functions as vertices on the two sides, and for each state w create one edge joining A(w) and B(w). Even if the output values are equal, vertices on opposite sides are kept distinct. Orient the edge from left to right if S(w) is 0, and in the opposite direction if it is 1. Parallel edges are retained as separate states.

**Decision criterion.** Observing the sender and the body together is safe if and only if, when only the edges that selected the left sender are retained, the in-degree and out-degree of every vertex are equal.

**Proof.** Balance over all edges is the individual safety of A and of B. Balance at the left endpoints of the edges that selected the left side is the condition that every cell of the observation (left, a) is safe. On the right side, the edges corresponding to the observation (right, b) are the unselected edges. Since the whole graph is already balanced, balance of the remainder is equivalent to balance of the selected part. Empty observation cells are not checked. □

This condition is the balance of a standard circulation, and there are prior results on cycle decomposition [R15]. Across the 618,240 instances on 8 states, there were 0 disagreements between the joint-table check and the edge-balance criterion. We make no claim that the result applies unchanged to nonuniform distributions, multiple secrets, cumulative observations, bounds above 1/2, or real natural language.

## 7.2  Moving to an Implementation

A pre-transmission check should include the sender, the recipient, the room, the presence or absence of a response, and the body in the form in which the recipient can actually link them. If refusals and delays are also observable, they should be included among the candidate functions. Even if the original text is hidden on a screen intended for external disclosure, search indexes and audit metadata may be linked through the same key. Operators who read audit records must also be assessed as a separate observer cohort.

**Example.** The execution log of the lab records the scenario, the decision, the execution identifier, and the order. Even without the body and the peer name, two events from the same execution can be linked. The anchor to be retained by the verifier and the set of readers of the records must be determined by a separate policy. Against an operator who can replace the local key and the records together, the current signatures alone cannot prove the history.

<!-- page -->

# 8  Conclusions on Novelty and Scope of Verification

## 8.1  Wording That May Be Used in the Paper

> This study counts policy violations that arise when sender selection and message body are observed together in a fixed finite message setting. It isolates a control group in which the body remains identical in every state, and provides reproducible experiments for cases in which per-region approval and uncertainty about transmission outcomes combine.

The claims to avoid are also specific. "The first joint-observation-based IFC," "the first control of cumulative inference," "a new join-decomposition theorem," and "the first signed-approval executor" cannot be defended against the literature compared here. We did not find the same counts of 15,360 and 6,336 in the sample examined. A numeric search can miss equivalent theorems or models expressed under other names, so it is not evidence of priority.

## 8.2  Search and Replication Method

As of 20 December 2026, we followed agent disclosure, compositional inference, knowledge-based policies, conflict hypergraphs, joins of simplicial complexes, partitioned operation, and visible choice and scheduling through searches of the public web and arXiv full text. For search results, we either compared directly with the definitions, propositions, and examples in the original texts or restricted ourselves to abstract-level evidence. Base sources are labeled S, and comparison sources added in this review are labeled R. Citation numbers indicate neither priority nor peer-review status.

The manuscript under review was pinned to the private Git commit 493dce3. An internal commit date cannot establish a public publication date. We did not exhaustively survey all languages, scholarly indexes, patents, or unpublished manuscripts. This review is a technical review that tests claims against public sources; it is not a peer-review decision.

## 8.3  A Falsifiable Next Step

Fix in advance synthetic tasks delivered to the same recipient from two different rooms, and contrast a method that checks the sender and the body separately with a method that checks them jointly. Keep the bodies, task lists, observers, and delivery delays identical under the two policies, and then report both the number of violations and the value of tasks wrongly withheld. If a hidden sender can be re-identified from timing or room names, revise the observation model.

The search queries, the evidence for each source, the exhaustive checking code, and the aggregate results are stored together in the research folder of the [experiment repository](https://github.com/Kairose-master/agent-message-lab). All models used are deterministic synthetic cases.

<!-- page -->

# Comparative Literature  ·  Mathematics and Agent Systems


**[R01]** Q. Dao et al.. [Extended Nestohedra and their Face Numbers](https://www-users.cse.umn.edu/~reiner/REU/DaoMengWellmanXuYostWolffYu2019.pdf#page=25). 2019 manuscript.

**[R02]** J. Xie & S. Li. [OCELOT: Inference-Leakage Budgets for Privacy-Preserving LLM Agents](https://arxiv.org/abs/2606.12341). arXiv:2606.12341.

**[R03]** J. Xu et al.. [MNC: Scope-Bound Semantic Declassification for Private LLM-Agent Communication](https://arxiv.org/pdf/2608.01719#page=4). arXiv:2608.01719.

**[R04]** Y. Ma & S. Schmid. [SecureClaw: Clawing Back Control of LLM Agents](https://schmiste.github.io/neurips26secureclaw.pdf). arXiv:2606.09549v3.

**[R05]** S. Asif & M. Mohammadi Amiri. [Information-Theoretic Privacy Control for Sequential Multi-Agent LLM Systems](https://arxiv.org/abs/2603.05520). arXiv:2603.05520.

**[R06]** S. N. Guria et al.. [ANOSY: Approximated Knowledge Synthesis with Refinement Types for Declassification](https://arxiv.org/abs/2203.12069). arXiv:2203.12069.

**[R07]** J. Biskup. [History-Dependent Inference Control of Queries by Dynamic Policy Adaption](https://dl.ifip.org/db/conf/dbsec/dbsec2011/Biskup11.pdf). DBSec 2011.

**[R08]** J. Chomicki & J. Marcinkowski. [Minimal-Change Integrity Maintenance Using Tuple Deletions](https://cse.buffalo.edu/~chomicki/papers-ic05.pdf#page=11). author PDF.

**[R09]** S. De Capitani di Vimercati et al.. [Fragments and Loose Associations: Respecting Privacy in Data Publishing](https://spdp.di.unimi.it/papers/pvldb2010.pdf). PVLDB 2010.

**[R10]** C. Lee et al.. [Implementing Linearizability at Large Scale and Low Latency](https://www.sigops.org/s/conferences/sosp/2015/current/2015-Monterey/126-lee-online.pdf). SOSP 2015.

**[R11]** Kobe University, JST CREST. [2 × 2 × 2 basic move](https://www.math.kobe-u.ac.jp/crest-c/2009-09/Lec/aoki-takemura-ohp.pdf#page=69). lecture slides.

**[R12]** M. S. Alvim et al.. [A Game-Theoretic Approach to Information-Flow Control via Protocol Composition](https://arxiv.org/abs/1803.10042). arXiv:1803.10042.

**[R13]** Y. Kawamoto & T. Given-Wilson. [Quantitative Information Flow for Scheduler-Dependent Systems](https://arxiv.org/abs/1509.08562). arXiv:1509.08562.

**[R14]** P. L. Williams & R. D. Beer. [Nonnegative Decomposition of Multivariate Information](https://arxiv.org/abs/1004.2515). arXiv:1004.2515.

**[R15]** F. Furini. [Circulations and their decomposition](https://fabiofurini.github.io/network-optimization/flows/min-cost-flow/circulations-and-their-decomposition/). Network Optimization.

<!-- page -->

# Foundational Literature  ·  Sources Cited in the Prior Manuscript

**[S01]** A. Sabelfeld and D. Sands. [Declassification: Dimensions and Principles](https://cs-www.cs.yale.edu/homes/dsc5/papers/sabelfeld-sands-jcs07.pdf). J. Computer Security 17(5), 517-548 (2009).

**[S02]** A. C. Myers and B. Liskov. [A Decentralized Model for Information Flow Control](https://www.cs.cornell.edu/andru/papers/iflow-sosp97/). SOSP 1997.

**[S08]** OWASP. [Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html). Cheat Sheet Series.

**[S19]** E. Debenedetti et al.. [Defeating Prompt Injections by Design](https://arxiv.org/pdf/2503.18813). arXiv 2503.18813 (2025).

**[S20]** M. Costa et al.. [Securing AI Agents with Information-Flow Control](https://arxiv.org/pdf/2505.23643). arXiv 2505.23643 (2025).

**[S25]** T. Pasquier et al.. [Practical Whole-System Provenance Capture](https://camflow.org/publications/socc-2017.pdf). SoCC 2017.

**[S28]** B. Schneier and J. Kelsey. [Secure Audit Logs to Support Computer Forensics](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html). ACM TISSEC 1999.

**[S32]** N. Hardy. [The Confused Deputy (or why capabilities might have been invented)](https://www.cs.utexas.edu/~witchel/380L/papers/hardy88confused.pdf). ACM SIGOPS Operating Systems Review 22(4), 36-38 (1988).

**[S34]** MCP. [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). 2026-07-28.

**[S37]** A. Birgisson et al.. [Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud](https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/). NDSS 2014.

**[S53]** Kairose-master. [Agent Messaging Architecture](https://github.com/Kairose-master/agent-messaging-architecture/blob/79b2b3f81967aafa9f26588460c1f07025df5e4e/content/en/chapters/ch08-case-study-peersync.md). Online monograph, snapshot 79b2b3f (2026).

**[S61]** V. Patil et al.. [The Sum Leaks More Than Its Parts: Compositional Privacy Risks and Mitigations in Multi-Agent Collaboration](https://arxiv.org/abs/2509.14284). arXiv:2509.14284 (2025).

**[S62]** J. Xu et al.. [Selection-Invariant Communication Compilers for Privacy-Aware Multi-Agent LLM Workflows](https://arxiv.org/abs/2609.26076). arXiv:2609.26076 (2026).

**[S63]** K. Kenthapadi, N. Mishra & K. Nissim. [Denials leak information: Simulatable auditing](https://theory.stanford.edu/~nmishra/Papers/denialsLeakInformation.pdf). J. Comput. Syst. Sci. 79, 1322–1340 (2013).

**[S64]** P. Mardziel et al.. [Dynamic Enforcement of Knowledge-based Security Policies](https://www.cs.umd.edu/~mwh/papers/beliefpol.pdf). CSF, 114–128 (2011).

**[S65]** S. Hunt and D. Sands. [A Quantale of Information](https://research.chalmers.se/publication/528939/file/528939_Fulltext.pdf). CSF, 94–108 (2021).

**[S66]** P. Bailis et al.. [Coordination Avoidance in Database Systems](https://www.vldb.org/pvldb/vol8/p185-bailis.pdf). PVLDB 8(3), 185–196 (2014).

**[S67]** V. Balegas et al.. [Extending Eventually Consistent Cloud Databases for Enforcing Numeric Invariants](https://arxiv.org/pdf/1503.09052). arXiv:1503.09052 (2015).
