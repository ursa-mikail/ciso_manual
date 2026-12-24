#!/usr/bin/env python3
"""Resumable full scan. usage: run.py <cvelistV5/cves> <kev.json> <out.csv.gz> [seconds]; rerun until DONE."""
import sys,os,csv,gzip,json,glob,time
from concurrent.futures import ThreadPoolExecutor
from scan import parse, classify
root,kevf,out=sys.argv[1:4]; budget=float(sys.argv[4]) if len(sys.argv)>4 else 1e9
os.makedirs("parts",exist_ok=True); t=time.time()
dirs=sorted(glob.glob(os.path.join(root,"*","*")))
with ThreadPoolExecutor(16) as ex:
    for d in dirs:
        if not os.path.isdir(d): continue
        part="parts/"+os.path.relpath(d,root).replace(os.sep,"_")+".json"
        if os.path.exists(part): continue
        if time.time()-t>budget: print("MORE",len(os.listdir("parts")),len(dirs)); sys.exit()
        rows=[classify(r) for r in ex.map(parse,glob.glob(d+"/CVE-*.json"))]
        json.dump(rows,open(part,"w"))
kev={v["cveID"] for v in json.load(open(kevf))["vulnerabilities"]}
rows=sorted(r for p in glob.glob("parts/*.json") for r in json.load(open(p)))
with gzip.open(out,"wt",newline="") as f:
    w=csv.writer(f); w.writerow(["cve_id","state","domain","system_control","basis","cwes","cvss","kev"])
    for r in rows: w.writerow(r+[int(r[0] in kev)])
print("DONE",len(rows))
