#!/usr/bin/env python3
"""Resumable: collect reference URLs for every published CVE into refparts/. usage: refs.py [seconds]"""
import os,sys,json,glob,time
from concurrent.futures import ThreadPoolExecutor
def one(p):
    with open(p,encoding='utf-8') as f: d=json.load(f)
    m=d['cveMetadata']
    if m.get('state')!='PUBLISHED': return None
    c=d['containers']['cna']
    u=list(dict.fromkeys(x.get('url','') for x in c.get('references',[]) if x.get('url','').startswith('http')))[:3]
    return [m['cveId'],m.get('datePublished','')[:10],' '.join(x.replace(' ','%20') for x in u)]
os.makedirs('refparts',exist_ok=True); t=time.time(); b=float(sys.argv[1]) if len(sys.argv)>1 else 1e9
with ThreadPoolExecutor(16) as ex:
    for d in sorted(glob.glob('cvelistV5/cves/*/*')):
        if not os.path.isdir(d): continue
        o='refparts/'+'_'.join(d.split('/')[-2:])+'.json'
        if os.path.exists(o): continue
        if time.time()-t>b: print('MORE'); sys.exit()
        json.dump([r for r in ex.map(one,glob.glob(d+'/CVE-*.json')) if r],open(o,'w'))
print('DONE')
