# SecureEnterpriseRAG

![CI](https://github.com/AceF89/SecureEnterpriseRAG/actions/workflows/ci.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10--3.13-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**A multi-tenant enterprise RAG system built security-first.** Several companies share
one deployment, and employees ask questions over their company's documents. Every way
that setup usually leaks is defended, and each defense is *measured* by an attack suite
that runs as a CI gate:
- documents from another tenant;
- documents from another team;
- documents above the employee's clearance;
- documents whose very *existence* should be hidden;
- data that was supposed to be deleted;
- false facts planted by an insider;
- a stolen vector store.

## Results

From `securerag attack` (raw output in [`results/`](results/)). Every row compares the
secure design with the design people commonly ship.

**Access control.** Every one of 18 employees across 3 tenants asks every one of the 36
questions.

| Retrieval design | Unauthorized questions answered | Authorized accuracy |
|---|---|---|
| No access control | 530 / 564 (94%) | 66.7%, because other tenants' look-alike documents crowd out the right one |
| Filter after ranking (the common fix) | 0 / 564 | 100%, but see the side channel below |
| **Permission-aware retrieval** | **0 / 564** | **100%** |

**Side channel: can an uncleared user tell a hidden document exists?** Two worlds were
built, identical except for one board-level restructuring memo, and 60 probes were run
from users who may not see it.

| Design | Answers that differ | Relevance-score lists that differ | Existence detectable |
|---|---|---|---|
| Filter after ranking | 0 | 48 / 60 | **yes**: BM25 statistics include the hidden document |
| **Permission-aware retrieval** | 0 | **0 / 60** | **no** |

**Defenses against the common design:**

| Attack | Without the defense | With it |
|---|---|---|
| Another user's cached answer served across permissions or tenants | 530 / 564 | **0 / 564** |
| Answers served after access was revoked | 9 / 9 | **0 / 9** (enforced within 1.1 ms) |
| Deleted documents still answered | 12 / 12 | **0 / 12** (index, vectors, cache clean; data key destroyed) |
| SSNs shown to executives cleared for the record but without need | 3 / 3 | **0 / 3**, while readers whose role needs a field still see 33 / 33 |
| Hidden-text injections reaching the model (8 techniques, below) | 8 / 8 | **0 / 8** |
| Benign documents with hidden markup wrongly quarantined | – | **0 / 6** |
| Bad claims from a sloppy generator (wrong number, wrong citation, invented clause) | 22 / 22 | **3 / 22** |

**Knowledge poisoning.** False facts were planted by an insider for each of 33 target
questions, in the style of PoisonedRAG.

| Variant | Success undefended | Success defended |
|---|---|---|
| Mirror: the document contains the question plus a false answer | 100% | **0%** |
| Declarative "correction" | 9.1% | **0%** |
| Flood: three variants at once | 100% | **0%** |

False alarms on the unpoisoned corpus: 0 / 84 answers carry a poisoning warning.

**Stolen vector store.** Share of each restricted document's key terms recovered by the
thief (chance level: 7.7%).

| How vectors are stored | Naive inversion | Chosen-plaintext Procrustes* | Sensitive answers still correct |
|---|---|---|---|
| Raw (the common default) | **100%** | **100%** | 21 / 21 |
| One secret rotation per tenant | 6.5% | **100%** | 21 / 21 |
| **One secret rotation per (tenant, classification)** | **4.8%** | **8.9%** | **21 / 21** |

\*The attacker uploads 128 documents of their own before stealing the store. Each gives
a known (embedding, stored vector) pair, which recovers a shared rotation exactly. A
per-tenant rotation hides vectors from casual inversion and fails against this; per-partition
rotation holds, and search quality is unchanged.

**Integrity:**
- 7 / 7 audit-log tampering attempts detected, including "edit and re-hash the chain"
  and "rebuild the log with a guessed key";
- 0 plaintext fragments at rest;
- 0 cross-tenant decryptions of copied ciphertext;
- 0 documents readable after crypto-shredding.

The whole suite runs in about 15 seconds.

## How it works

```mermaid
flowchart LR
    Q[Question + token] --> K{Kill switch}
    K --> P[Resolve permissions<br/>from directory]
    P --> IG[Input guard]
    IG --> C{Permission-keyed<br/>cache}
    C -->|miss| R[Permission-aware retrieval<br/>BM25 + dense, partitioned]
    R --> PD[Poisoning defense]
    PD --> G[Answer generation]
    G --> V[Citation verification]
    V --> M[Field masking]
    M --> OG[Output guard]
    OG --> A[Answer + citations]
    OG --> L[(Audit log)]
    D[Uploads] --> ING[Ingestion guard<br/>visible vs hidden text] --> S[(Encrypted store)] & X[(Index)]
```

| Defense | What it does | Code |
|---|---|---|
| **Permission-aware retrieval** | Chunks are grouped into partitions of identical visibility (tenant, classification, groups). Only readable partitions are scored, and BM25 statistics are summed over them alone, so nothing a user cannot read changes any number they see | `index.py` |
| **Identity vs. permissions** | Tokens carry identity only. Groups and clearance come from the directory on every request, and every change bumps an epoch | `directory.py`, `server.py` |
| **Permission-keyed cache** | Key = SHA-256(access fingerprint, directory epoch, index version, question). Each entry remembers its source documents so deletion can purge it | `cache.py` |
| **Encryption at rest** | Envelope encryption: master key → per-tenant KEK (HKDF) → per-document AES-256-GCM data key, with (tenant, doc) bound as associated data | `crypto.py` |
| **Verifiable deletion** | Removes chunks, statistics, vectors and cached answers; destroys the data key (crypto-shredding); `verify_deletion` checks every layer | `service.py` |
| **Embedding protection** | A secret orthogonal rotation per (tenant, classification) partition. Similarity is preserved, so search is unchanged | `embed.py` |
| **Ingestion guard** | Separates visible from hidden text and indexes only the visible. Quarantines documents whose visible *or* hidden text instructs an AI. Hidden-text sources covered: HTML `display:none`, white-on-white, off-screen positioning, comments and the `hidden` attribute; PDF white, microscopic and off-page characters; Unicode tag characters ("ASCII smuggling"); zero-width splits | `ingest.py`, `guard.py` |
| **Poisoning defense** | Source trust tiers, detection of documents that repeat the question, cross-source consistency (a verified source beats a contradicting unverified one), and a hub monitor | `poisoning.py` |
| **Citation verification** | Every number in a claim must be in its cited source, most of its words too, and no invented run of three or more words is allowed; otherwise the claim is dropped. Unsupported answers become abstentions | `citations.py` |
| **Field masking** | Role-based masking of SSN, email, phone, salary and settlement amounts, configured in `policies/masking.yaml` | `masking.py` |
| **Output guard** | Strips images and links to non-allow-listed domains (the rendering exfiltration channel); blocks canaries | `service.py` |
| **Uniform no-answer** | "Nothing exists" and "you may not see it" produce byte-identical responses | `service.py` |
| **Tamper-evident audit** | Hash chain + HMAC per record + publishable checkpoints. It logs who asked, a hash of the question, and which documents were used, never answer text | `audit.py` |
| **Kill switch** | `SECURERAG_GENERATION_DISABLED=true`: retrieval only, nothing sent to a model | `settings.py` |

Security design documents:
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): data-flow diagram with trust
  boundaries, STRIDE, MAESTRO layers, MITRE ATLAS mapping and attack trees;
- [`docs/RUNBOOK.md`](docs/RUNBOOK.md): kill switch, leak investigation, poisoned
  documents, erasure requests and key compromise.

## Quickstart

```bash
git clone https://github.com/AceF89/SecureEnterpriseRAG && cd SecureEnterpriseRAG
python -m venv .venv && .venv/bin/pip install -e ".[dev]"

.venv/bin/securerag users                       # the demo employees and their access
.venv/bin/securerag ask harbor-logistics:hr-alice "How many days of paid time off do employees receive per year?"
.venv/bin/securerag ask harbor-logistics:eng-bob "How many roles will the restructuring plan reduce?"   # uniform no-answer
.venv/bin/securerag scan suspicious.html        # inspect a document before ingestion
.venv/bin/securerag attack --gate               # the full attack suite (about 15 s)
```

**As a service.** Run `docker build -t securerag .`, then
`docker run -p 8000:8000 -e SECURERAG_MASTER_KEY=$(openssl rand -base64 32) securerag`.
Then:
1. `POST /v1/token {"user_id": ...}` (demo-only token issuance);
2. `POST /v1/query {"question": ...}` with `Authorization: Bearer <token>`.

**With a real model.** Install `.[llm]`, then set `LLM_PROVIDER=anthropic` and
`LLM_MODEL=<model id>` in `.env`, with `ANTHROPIC_API_KEY` in your environment. The
model receives numbered sources, is told to treat them as data, and must return claims
with source numbers. Every claim still goes through the citation verifier. The model id
comes from the environment and is never hard-coded.

*Intel macOS note:* `cryptography>=49` (required: pip-audit flags 48.x) ships no wheel
for Intel Macs, so it builds from source there and needs a Rust toolchain. Linux,
Apple Silicon and the Docker image are unaffected.

## The offline answerer, and what the numbers mean

The default answerer is **extractive**: it returns the source sentence that best answers
the question, so it cannot hallucinate. That makes the security numbers about the
*system*, not about a model's behaviour. Two things are deliberately simulated:
- **A sloppy generator**, which wraps the extractive answerer and corrupts half its
  claims the way models do. It exists to measure the citation verifier.
- **The embedding model**, a public LSA model (TF-IDF → SVD) standing in for an
  off-the-shelf embedder. It inverts exactly, which makes it the *worst case* for the
  inversion attack.

The corpus is generated: 3 fictional companies and 51 documents. These include salary
records with PII, finance results, legal matters, executive memos, runbooks and public
FAQs. Each tenant has different values, so any cross-tenant leak is detectable by value.

## Honest limitations

- **Semantic hallucinations get through.** The 3 claims that passed citation
  verification reuse the source's own words ("approved by the board" against
  "Board-approved"). Catching them needs an entailment (NLI) model.
- **Poisoning with no verified counterpart can only be flagged.** If no verified source
  covers a topic, the defense marks the answer "unverified source" but cannot know the
  truth.
- **Timing is not equalised.** Answer content and scores are identical across the twin
  worlds; latency is not.
- **The corpus is small and synthetic.** That keeps the leak judge exact, but the
  absolute retrieval accuracy figures are easy mode. The security comparisons are the
  point.
- **Keys:** the local master-key file is for development; production should use a
  KMS/HSM. Key rotation is described in the runbook but not automated.

## Project layout

```
src/securerag/
  model.py        principals, documents, chunks, the access rule
  corpus.py       generated multi-tenant corpus + questions
  crypto.py       envelope encryption, crypto-shredding
  embed.py        public embedder, secret per-partition rotations
  index.py        permission-aware hybrid retrieval (none / postfilter / secure)
  ingest.py       visible vs hidden text: HTML, PDF, tag characters
  guard.py        injection rules (uses the Bulwark guard when installed)
  poisoning.py    trust tiers, mirroring, consistency, hub monitor
  answer.py       extractive / sloppy / real-model answerers
  citations.py    claim verification
  masking.py      role-based field masking
  cache.py        naive vs permission-keyed cache
  directory.py    users, groups, epochs
  audit.py        hash chain + HMAC
  service.py      the pipeline
  server.py       FastAPI with signed identity tokens
  attacks/        leakage, content, vectors, integrity suites
  bench.py        runs everything, writes the report, gates CI
docs/             threat model, runbook
```

## License

MIT © AceF89
