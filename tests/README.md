# Detection corpus

112 labelled samples (sender / content / channel / expected level,
optional sender history) covering genuine bank `#` notices, parcels,
family chat, OTP, marketing, gov/telco, email, and fake bank /
parcel / family / investment / gov / phishing-link scams.

Run (Python mirror of ScamAnalyzer.kt; keep lists in sync):

    python3 run_corpus.py --mode baseline   # v0.3.8 logic
    python3 run_corpus.py --mode new        # v0.3.9 combo scoring

Results 2027-01-02: baseline 94/112 exact (83.9%), FP 5, FN 3;
new 111/112 exact (99.1%), FP 0, FN 1 (x-06: unknown number claiming
to be property management, no link/money request -> LOW).
Corpus is hand-built, so treat as regression test, not field accuracy.
