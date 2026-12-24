import csv,gzip,json,glob,re,os,collections as C
O='/mnt/user-data/outputs/ciso_manual'; os.makedirs(O+'/cve',exist_ok=True); os.makedirs(O+'/tools',exist_ok=True)
refs={}
for p in glob.glob('refparts/*.json'):
    for i,d,u in json.load(open(p)): refs[i]=(d,u)
rows=[r for r in csv.DictReader(gzip.open('cve_domain_map.csv.gz','rt')) if r['state']=='PUBLISHED']
fam={r['cve_id']:(r['family_id'],r['family_name'],r['subcategory']) for r in csv.DictReader(gzip.open('software_family_map.csv.gz','rt'))}
kev={v['cveID']:v for v in json.load(open('kev.json'))['vulnerabilities']}
CL=dict(SC00='Unclassified',SC01='Spatial memory',SC02='Temporal memory',SC03='Integer',SC04='Privilege / access',SC05='Authentication',SC06='Path / link',SC07='Injection',SC08='Races',SC09='Availability',SC10='Info leak',SC11='Crypto / trust',SC12='Parsing / SSRF')
key=lambda i:(int(i.split('-')[1]),int(i.split('-')[2]))
def org(i): return f'https://www.cve.org/CVERecord?id={i}'
def nvd(i): return f'https://nvd.nist.gov/vuln/detail/{i}'
by=C.defaultdict(list)
for r in rows: by[r['domain']].append(r)
for d,x in by.items():
    x.sort(key=lambda r:key(r['cve_id']))
    with gzip.open(f'{O}/cve/{d}.csv.gz','wt',newline='',compresslevel=6) as f:
        w=csv.writer(f); w.writerow('cve_id published class class_name family_id family_name subcategory cwes cvss kev cve_org_url nvd_url reference_urls'.split())
        for r in x:
            i=r['cve_id'];p,u=refs.get(i,('',''))
            w.writerow([i,p,r['system_control'],CL[r['system_control']],*fam.get(i,('','','')),r['cwes'],r['cvss'],r['kev'],org(i),nvd(i),u])
def mm(root,groups):
    s='## Taxonomy\n\n```mermaid\nflowchart LR\n  R["'+root+'"]\n'
    for n,(g,leaves) in enumerate(groups):
        s+=f'  R --> G{n}["{g}"]\n'
        for m,l in enumerate(leaves): s+=f'  G{n} --> L{n}_{m}["{l}"]\n'
    return s+'```\n'
def cls(d):
    c=C.Counter(r['system_control'] for r in by[d])
    f=lambda ids:[f'{k} {CL[k]}: {c[k]:,}' for k in ids]
    return [('Memory',f(['SC01','SC02','SC03'])),('Access',f(['SC04','SC05','SC06'])),('Input',f(['SC07','SC12'])),('Behaviour',f(['SC08','SC09','SC10','SC11'])),('Other',f(['SC00']))]
sw=C.Counter(v[0] for v in fam.values()); nm={v[0]:v[1].split(' (')[0] for v in fam.values()}
g=lambda ids:[f'{k} {nm[k]}: {sw[k]:,}' for k in ids if k in sw]
TAX=dict(system=mm('System CVEs',cls('system')),network=mm('Network CVEs',cls('network')),
 software=mm('Software CVEs',[('Memory and types',g(['F1','F2','F3','F4'])),('Input',g(['F5'])),('Identity and data',g(['F8','F9','F10'])),('Runtime',g(['F6','F7','F12'])),('Supply and other',g(['F11','F13','F14','U0','R0']))]),
 hardware=mm('Hardware CVEs',cls('hardware')),service=mm('Service CVEs',cls('service')),protocol=mm('Protocol CVEs',cls('protocol')),
 identity=mm('Non-CVE risk',[('Identity',['Phishing and MFA','Sessions and tokens','Privilege and machine identity']),('People',['Social engineering','Fraud and deepfakes','Insider']),('External',['Third parties','Misconfiguration']),('AI agents',['Prompt injection','Excess tool access'])]),
 resilience=mm('Resilience',[('Prepare',['Crown jewels','Backups']),('Respond',['Containment','Ransomware','Reporting clocks']),('Prove',['Tests','Mapping accuracy','Funding'])]))
def stats(d):
    x=by[d];c=C.Counter(r['system_control'] for r in x);k=C.Counter(r['system_control'] for r in x if r['kev']=='1')
    s=f"{len(x):,} published CVEs, {sum(k.values())} known exploited. Full list with links: [cve/{d}.csv.gz](cve/{d}.csv.gz). Classes are rule-assigned; precision unmeasured.\n\n| Class | CVEs | KEV | Playbook focus |\n|---|---:|---:|---|\n"
    foc=dict(SC01='Mitigations, fuzzing, supplier memory-safety plan',SC02='Patch, reduce reachable features',SC03='Checked arithmetic, input bounds',SC04='Least privilege, deny by default',SC05='MFA, no default secrets',SC06='Containment checks, file permissions',SC07='No shell, parameterised input',SC08='Patch, atomic operations',SC09='Limits, redundancy',SC10='Minimise data, rotate after leak',SC11='Signed updates, strong algorithms',SC12='Sandbox parsers, restrict egress',SC00='Baseline, hand-review KEV')
    for i in sorted(CL): s+=f"| {i} {CL[i]} | {c[i]:,} | {k[i]} | {foc[i]} |\n"
    return s
def appendix(d):
    k=sorted((r for r in by[d] if r['kev']=='1'),key=lambda r:(fam.get(r['cve_id'],(r['system_control'],))[0],key(r['cve_id'])))
    s=f"\n## Appendix · Known-exploited CVEs with references ({len(k)})\n\n| Class | CVE | NVD | Product | Reference |\n|---|---|---|---|---|\n"
    for r in k:
        i=r['cve_id'];v=kev[i];u=refs.get(i,('',''))[1].split()
        prod=(v['vendorProject']+' '+v['product']).replace('|','/')
        ref=f"[advisory]({u[0].replace('(','%28').replace(')','%29').replace('|','%7C')})" if u else '—'
        s+=f"| {fam.get(i,(r['system_control'],))[0]} | [{i}]({org(i)}) | [NVD]({nvd(i)}) | {prod} | {ref} |\n"
    return s
files='system network software hardware service protocol identity resilience'.split()
for d in files:
    p=f'm/{d}.md' if os.path.exists(f'm/{d}.md') else f'{d}.md'
    s=open(p).read().split('\n## Appendix')[0]
    s=re.sub(r'\*\*Siblings[^\n]*\n','',s).replace('full-proof','')
    if '@@TAX@@' in s: s=s.replace('@@TAX@@',TAX[d])
    else: s=s.replace('\n## 0.','\n'+TAX[d]+'\n## 0.',1)
    if '@@STATS@@' in s: s=s.replace('@@STATS@@',stats(d))
    s=s.replace('## 3. Universal baseline','<a id="baseline"></a>\n## 3. Universal baseline')
    s=re.sub(r'\n### (SC\d\d)',lambda m:f'\n<a id="{m[1].lower()}"></a>\n### {m[1]}',s)
    s=s.replace('cve_domain_map.csv.gz` holds','cve/*.csv.gz` hold').replace('`software_family_map.csv.gz` lists','`cve/software.csv.gz` lists')
    if d in by: s+=appendix(d)
    h,rest=s.split('\n',1)
    open(f'{O}/{d}.md','w').write(f'{h}\n\n[← Master list](README.md) · all CVE links: '+(f'[cve/{d}.csv.gz](cve/{d}.csv.gz)' if d in by else '[see master](README.md#cve)')+'\n'+rest)
tot=len(rows)
R=f"""# CISO Manual — Master List

Data as of 24 Dec 2026. {tot:,} published CVEs routed, {len(kev):,} known exploited (19,589 rejected records excluded). This gives full routing coverage, not a guarantee against breach.

```mermaid
flowchart TB
  M["Master list"] --> C["CVE volumes"]
  M --> N["Beyond CVEs"]
  C --> S["System"] & W["Network"] & A["Software"]
  C --> H["Hardware"] & V["Service"] & P["Protocol"]
  N --> I["Identity, people, third parties, AI"]
  N --> Z["Resilience, reporting, proof"]
```

## Volumes
| Volume | CVEs | KEV | All CVEs with URLs | Owner |
|---|---:|---:|---|---|
"""
for d,o in zip(files,['Platform','Network','Engineering','Infrastructure','Cloud','Security architecture','Identity','CISO']):
    n=f"{len(by[d]):,}" if d in by else '—'; k=sum(r['kev']=='1' for r in by[d]) if d in by else '—'
    R+=f"| [{d}.md]({d}.md) | {n} | {k} | "+(f"[csv](cve/{d}.csv.gz)" if d in by else '—')+f" | {o} |\n"
R+="""
## One-glance control board
Status: ☐ not started · ◐ partial · ☑ tested

| # | Control | Where | NIST CSF 2.0 | Target | Evidence | Status |
|---|---|---|---|---|---|---|
"""
ctl=[('Asset, software and service inventory','system.md#baseline','Identify','≥ 98%','Reconciliation report'),('Risk ownership and exceptions','resilience.md','Govern','0 expired','Register'),('Exploited-flaw patching','system.md','Protect','P0 ≤ 72 h','Scan plus ticket'),('Hardened platforms','system.md#baseline','Protect','≥ 95%','Drift report'),('Edge and management plane','network.md#baseline','Protect','0 public admin','External scan'),('Secure build and dependencies','software.md#baseline','Protect','Signed 100%','Provenance'),('Firmware and boot trust','hardware.md#baseline','Protect','≥ 98%','Attestation'),('Cloud and SaaS posture','service.md#baseline','Protect','0 public data','Posture report'),('Cryptography and PQC','protocol.md#baseline','Protect','Inventory done','CBOM'),('MFA, privilege, third parties','identity.md#baseline','Protect','MFA 100%','IdP export'),('AI agent control','identity.md','Govern','100% inventoried','Agent register'),('Logging and detection','system.md#baseline','Detect','≥ 98%','SIEM coverage'),('Incident and reporting','resilience.md','Respond','Clocks met','Exercise record'),('Recovery','resilience.md#baseline','Recover','Restores pass','Test log')]
for n,(a,l,c,t,e) in enumerate(ctl,1): R+=f"| {n} | {a} | [{l.split('.')[0]}]({l}) | {c} | {t} | {e} | ☐ |\n"
R+="""
## Fix clock at a glance
| Tier | System | Network edge | Software |
|---|---|---|---|
| P0 contain / fix | 24 h / 72 h | 4 h / 72 h | 24 h / 72 h |
| P1 fix | 14 d | 7 d | 14 d |
| P2 fix | 30 d | 30 d | 30 d |
| P3 fix | 90 d | 90 d | 90 d |

Hardware, service and protocol items follow the system tiers unless the volume sets a shorter one.

## Weakness class index
"""
R+=' · '.join(f"[{i.upper()}](system.md#{i})" for i in [f'sc{n:02d}' for n in range(1,13)])
R+="""

## Order of work
1. Exploited and exposed flaws; close public management. 2. Phishing-resistant MFA. 3. Restorable backups. 4. Inventory and logging. 5. Everything else by risk.

<a id="cve"></a>
## Finding one CVE
`zgrep '^CVE-2021-44228,' cve/*.csv.gz` shows its volume, class, cve.org, NVD and up to three reference URLs.

## Refresh
Scripts are in `tools/`. Run `run.py`, `sw.py` (needs your v4 CSV), `refs.py`, then `build.py`, from one working folder (see paths at the top of each script).
"""
open(O+'/README.md','w').write(R)
os.system(f'cp tools/scan.py tools/run.py tools/sw.py tools/refs.py m/build.py m/hardware.md m/service.md m/protocol.md m/identity.md m/resilience.md {O}/tools/')
bad=[]
for f in glob.glob(O+'/*.md'):
    for l in re.findall(r'\]\((?!http)([^)]+)\)',open(f).read()):
        a,_,h=l.partition('#'); t=O+'/'+a if a else f
        if not os.path.exists(t) or (h and f'id="{h}"' not in open(t).read()): bad.append((os.path.basename(f),l))
print('broken',bad[:10],len(bad))
print('csvrows',sum(len(x) for x in by.values()),'norefs',sum(1 for r in rows if not refs.get(r['cve_id'],('',''))[1]))
