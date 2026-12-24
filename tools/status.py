#!/usr/bin/env python3
"""One-screen health of controls.csv. status: met | failed | exception | (blank). Dates: YYYY-MM-DD."""
import collections, csv, datetime as dt, pathlib
today = dt.date.today()
def date(s):
    try: return dt.date.fromisoformat(s.strip())
    except ValueError: return None
tally = collections.defaultdict(collections.Counter)
for r in csv.DictReader((pathlib.Path(__file__).resolve().parent.parent / "controls.csv").open()):
    s, seen, exp = r["status"].strip().lower(), date(r["last_evidence"]), date(r["exception_expires"])
    if s == "met" and seen and 0 <= (today - seen).days <= 90 and r["owner"].strip(): k = "green"
    elif s == "exception" and exp and exp >= today and r["owner"].strip(): k = "exception"
    elif s == "failed": k = "FAILED"
    else: k = "blank_or_stale"
    tally[r["volume"]][k] += 1
cols = ["green","exception","FAILED","blank_or_stale"]
print(f"{'volume':20}" + "".join(f"{c:>16}" for c in cols))
for v, c in tally.items(): print(f"{v:20}" + "".join(f"{c[k]:16}" for k in cols))
