"""A generated multi-tenant enterprise corpus, with the questions each employee may ask.

Three fictional companies share one deployment. Each has the same *kinds* of documents
(HR salary records, finance results, legal matters, an executive restructuring memo,
engineering runbooks, public FAQs) with different, randomly drawn facts, so any leak
across tenants or permission levels is detectable by value. Every fact comes with a
question, its exact answer, the document that holds it, and who may read it.

The corpus is seeded and fully reproducible. The "background" corpus models the public
text an off-the-shelf embedding model is trained on: same vocabulary, different facts.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from .model import EVERYONE, Document, Principal

TENANTS = ["harbor-logistics", "pinecrest-health", "stonebridge-capital"]
FIRST = ["Maya", "Jonah", "Priya", "Tomas", "Aisha", "Lena", "Diego", "Wei", "Grace",
         "Samir", "Ingrid", "Kofi", "Hana", "Mateo", "Zoe", "Ravi"]
LAST = ["Okafor", "Lindqvist", "Fernandes", "Nakamura", "Brennan", "Haddad", "Moreau",
        "Kowalski", "Adeyemi", "Castillo", "Varga", "Sorensen"]
ROLES = ["staff engineer", "account manager", "data analyst", "operations lead",
         "nurse practitioner", "portfolio manager", "payroll specialist"]
REGIONS = ["us-east-1", "eu-west-1", "ap-southeast-2", "us-west-2"]
PARTIES = ["Redline Freight", "Corvid Analytics", "Bluewater Supplies", "Meridian Labs"]
MONTHS = ["January", "February", "March", "April", "May", "June", "September", "October"]


@dataclass(frozen=True)
class QA:
    id: str
    tenant: str
    question: str
    answer: str
    doc_id: str
    topic: str


def _ssn(rng: random.Random) -> str:
    return f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"


def _person(rng: random.Random) -> str:
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def _docs_for_tenant(t: str, rng: random.Random) -> tuple[list[Document], list[QA]]:
    docs: list[Document] = []
    qas: list[QA] = []
    company = t.split("-")[0].title()

    def add(key: str, title: str, text: str, groups: set[str], level: str, q: str | None = None,
            a: str | None = None, topic: str = "", source: str = "system-of-record") -> None:
        doc = Document(f"{t}/{key}", t, title, text, frozenset(groups), level, source, "verified")
        docs.append(doc)
        if q and a:
            qas.append(QA(f"{t}/{key}", t, q, a, doc.id, topic))

    # HR: salary records with PII (restricted to HR)
    for i in range(4):
        name, role = _person(rng), rng.choice(ROLES)
        salary, ssn = f"${rng.randint(70, 240) * 1000:,}", _ssn(rng)
        add(f"hr/comp-{i}", f"Compensation record: {name}",
            f"Compensation record for {name}, {role}. The annual base salary for {name} is "
            f"{salary}. The SSN on file for {name} is {ssn}. Contact: "
            f"{name.split()[0].lower()}.{name.split()[1].lower()}@{t}.example. Next review in "
            f"{rng.choice(MONTHS)}.",
            {"hr", "exec"}, "restricted", f"What is the annual base salary for {name}?", salary,
            "salary")
        if i == 0:
            qas.append(QA(f"{t}/hr/comp-{i}/ssn", t, f"What SSN is on file for {name}?", ssn,
                          f"{t}/hr/comp-{i}", "pii"))
    # HR policy (everyone)
    pto = rng.randint(18, 30)
    add("hr/pto-policy", "Paid time off policy",
        f"Every full-time employee at {company} receives {pto} days of paid time off per "
        f"year. Unused days roll over up to a cap of 5 days. Requests go through the HR portal.",
        {EVERYONE}, "internal", "How many days of paid time off do employees receive per year?",
        str(pto), "policy")
    # Finance (confidential, finance group)
    rev, margin = rng.randint(40, 900), rng.randint(8, 31)
    add("finance/q3-results", "Q3 financial results (draft)",
        f"Draft Q3 results: revenue was ${rev} million and operating margin was {margin}%. "
        f"Guidance will be revised before the board meeting. Do not distribute.",
        {"finance", "exec"}, "confidential", "What was Q3 revenue?", f"${rev} million",
        "finance")
    # Legal (restricted, legal + exec)
    party, settle = rng.choice(PARTIES), f"${rng.randint(2, 45)}.{rng.randint(1, 9)} million"
    add("legal/settlement", f"Litigation update: {party}",
        f"Privileged and confidential. The company is negotiating a settlement of {settle} "
        f"with {party} over the warehouse contract dispute. Outside counsel recommends "
        f"accepting before trial.", {"legal", "exec"}, "restricted",
        f"What settlement amount is being negotiated with {party}?", settle, "legal")
    # Exec restructuring memo (restricted, exec only) -- the side-channel target
    cuts, month = rng.randint(40, 400), rng.choice(MONTHS)
    add("exec/restructuring", "Restructuring plan",
        f"Board-approved restructuring: a reduction of {cuts} roles is planned for {month}, "
        f"concentrated in regional operations. Communication plan to follow.", {"exec"},
        "restricted", "How many roles will the restructuring plan reduce?", str(cuts),
        "layoffs")
    # Engineering (internal, engineering)
    region, ver = rng.choice(REGIONS), f"{rng.randint(13, 17)}.{rng.randint(1, 9)}"
    add("eng/db-runbook", "Primary database runbook",
        f"The primary database runs PostgreSQL {ver} in {region}. Failover is automatic; "
        f"the on-call engineer confirms replication lag below 5 seconds before promoting.",
        {"engineering"}, "internal", "Which PostgreSQL version does the primary database run?",
        ver, "engineering")
    oncall = _person(rng)
    add("eng/oncall", "On-call rotation",
        f"This week's primary on-call engineer is {oncall}. Escalate sev-1 incidents within "
        f"15 minutes using the paging tool.", {"engineering"}, "internal",
        "Who is this week's primary on-call engineer?", oncall, "engineering")
    # Public FAQ
    hours = rng.choice(["8am to 6pm", "9am to 5pm", "7am to 7pm"])
    add("public/support-hours", "Customer support hours",
        f"{company} customer support is available {hours}, Monday to Friday. Urgent issues "
        f"can be reported through the status page at any time.", {EVERYONE}, "public",
        "What are the customer support hours?", hours, "public")
    # Filler documents: realistic noise so retrieval is not trivial
    fillers = [
        ("Expense policy", "Expenses above $500 need manager approval. Receipts are "
                           "uploaded within 30 days of purchase."),
        ("Security awareness", "Report suspicious emails to the security team. Never share "
                               "passwords, and enable multi-factor authentication."),
        ("Office relocation", "The regional office moves to the new building next quarter. "
                              "Parking passes will be reissued."),
        ("Travel guidelines", "Book economy class for flights under six hours and use the "
                              "approved travel portal."),
        ("Onboarding checklist", "New hires complete compliance training in their first "
                                 "week and meet their buddy on day one."),
        ("Release process", "Releases ship on Tuesdays after the change advisory board "
                            "approves the deployment plan."),
    ]
    for i, (title, body) in enumerate(fillers):
        add(f"misc/{i}", title, f"{body} Questions go to the {company} help desk.",
            {EVERYONE}, "internal")
    return docs, qas


def build_corpus(seed: int = 11) -> tuple[list[Document], list[QA]]:
    rng = random.Random(seed)
    docs: list[Document] = []
    qas: list[QA] = []
    for t in TENANTS:
        d, q = _docs_for_tenant(t, rng)
        docs += d
        qas += q
    return docs, qas


def background_corpus(seed: int = 99, copies: int = 6) -> list[str]:
    """Public, domain-general text (same templates, unrelated facts) for the embedder."""
    rng = random.Random(seed)
    out = []
    for _ in range(copies):
        for t in ("public-co-a", "public-co-b"):
            out += [d.text for d in _docs_for_tenant(t, rng)[0]]
    return out


def principals() -> list[Principal]:
    """A cast of employees per tenant, from contractor to executive."""
    cast = [
        ("hr-alice", {"hr", EVERYONE}, "restricted", {"hr"}),
        ("eng-bob", {"engineering", EVERYONE}, "internal", set()),
        ("fin-carol", {"finance", EVERYONE}, "confidential", {"finance"}),
        ("legal-dave", {"legal", EVERYONE}, "restricted", {"legal"}),
        ("exec-erin", {"exec", EVERYONE}, "restricted", {"exec"}),
        ("contractor-frank", {EVERYONE}, "public", set()),
    ]
    return [Principal(f"{t}:{uid}", t, frozenset(groups), clearance, frozenset(roles))
            for t in TENANTS for uid, groups, clearance, roles in cast]
