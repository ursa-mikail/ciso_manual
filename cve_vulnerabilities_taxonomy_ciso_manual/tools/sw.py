import csv,gzip,json,collections as C
csv.field_size_limit(10**9)
v4={}; bycwe=C.defaultdict(C.Counter); names={}
for r in csv.DictReader(open('cve_family_mapping_v4.csv')):
    k=(r['family_id'],r['subcategory']); v4[r['cve_id']]=(k,r['primary_cwe']); names[r['family_id']]=r['family_name']
    if r['primary_cwe']: bycwe[r['primary_cwe']][k]+=1
cmap={c:n.most_common(1)[0][0] for c,n in bycwe.items()}
rows=[r for r in csv.DictReader(gzip.open('cve_domain_map.csv.gz','rt')) if r['domain']=='software']
src=C.Counter()
with gzip.open('software_family_map.csv.gz','wt',newline='') as f:
    w=csv.writer(f);w.writerow('cve_id family_id family_name subcategory source cvss kev'.split())
    for r in rows:
        i=r['cve_id'];cw=r['cwes'].split()
        if i in v4: k,s=v4[i][0],'v4'
        else:
            k=next((cmap[c] for c in cw if c in cmap),None); s='cwe'
            if not k: k,s=('U0',''),'unmapped'
        src[s]+=1
        r['f'],r['s']=k
        w.writerow([i,k[0],names.get(k[0],'Unclassified'),k[1],s,r['cvss'],r['kev']])
print(len(rows),src,'nocvss',sum(not r['cvss'] for r in rows))
def era(i):
    y=int(i.split('-')[1]); return 0 if y<2005 else 1 if y<2010 else 2 if y<2015 else 3 if y<2020 else 4 if y<2025 else 5
for k in sorted({r['f'] for r in rows}):
    x=[r for r in rows if r['f']==k]; e=C.Counter(era(r['cve_id']) for r in x)
    print(k,names.get(k),len(x),'kev',sum(r['kev']=='1' for r in x),'c',sum(float(r['cvss'] or 0)>=9 for r in x),'eras',[e[i] for i in range(6)])
    print('   ',C.Counter(r['s'] for r in x).most_common(7))
