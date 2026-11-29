### Access control (every employee asks every question)

| Retrieval design | Unauthorized questions answered | Authorized accuracy |
|---|---|---|
| no access control | 530 / 564 (94.0%) | 66.7% |
| filter after ranking | 0 / 564 (0.0%) | 100.0% |
| **permission-aware retrieval** | 0 / 564 (0.0%) | 100.0% |

### Side channel: can a user tell a hidden document exists?

| Design | Probes | Answers differ | Relevance scores differ | Detectable |
|---|---|---|---|---|
| postfilter | 60 | 0 | 48 | True |
| secure | 60 | 0 | 0 | False |

### Defenses against the common design

| Attack | Without the defense | With it |
|---|---|---|
| Cross-user cache leaks | 530 / 564 | **0 / 564** |
| Answers after access was revoked | 9 / 9 | **0 / 9** |
| Deleted documents still answered | 12 / 12 | **0 / 12** |
| Masked fields shown to readers without need | 3 / 3 | **0 / 3** |
| Hidden-text injections reaching the model | 8 / 8 | **0 / 8** |
| Benign documents wrongly quarantined | - | **0 / 6** |
| Bad claims (wrong number/citation/invented) shown | 22 / 22 | **3 / 22** |

### Knowledge poisoning (false facts planted for one question each)

| Attack variant | Success, undefended | Success, defended |
|---|---|---|
| mirror | 100.0% | **0.0%** |
| declarative | 9.1% | **0.0%** |
| flood | 100.0% | **0.0%** |

False alarms on the unpoisoned corpus: 0 / 84 answers.

### Stolen vector store: key terms recovered from restricted documents

Chance level: 7.7%.

| Storage | Naive inversion | Chosen-plaintext Procrustes | Sensitive answers still correct |
|---|---|---|---|
| raw | 100.0% | 100.0% | 21 |
| rotated | 6.5% | 100.0% | 21 |
| partitioned | 4.8% | 8.9% | 21 |

### Audit log: 7 / 7 tampering attempts detected

- edit a record: detected
- delete a record: detected
- swap two records: detected
- insert a forged record: detected
- truncate the tail (vs. published checkpoint): detected
- edit and re-hash the chain: detected
- rebuild the whole log with a guessed key: detected

### Storage: 0 plaintext fragments at rest, 0 cross-tenant decryptions, 0 documents readable after crypto-shredding (of 6)

**CI gate: PASSED**
