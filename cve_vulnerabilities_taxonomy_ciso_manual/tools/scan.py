#!/usr/bin/env python3
"""Scan every record in CVEProject/cvelistV5 -> one row per CVE: domain + system control.
usage: scan.py <cvelistV5/cves> <kev.json> <out.csv.gz>"""
import sys, os, re, json, csv, gzip
from multiprocessing import Pool

def parse(p):
    with open(p, encoding="utf-8") as f: d = json.load(f)
    m = d["cveMetadata"]; i = m["cveId"]; st = m.get("state")
    if st != "PUBLISHED": return (i, st, "", "", "", "", "")
    c = d.get("containers", {}); cna = c.get("cna", {})
    boxes = [cna] + c.get("adp", [])
    desc = " ".join(x.get("value", "") for x in cna.get("descriptions", []) if x.get("lang","").lower().startswith("en"))
    cwes, cvss = [], ""
    for b in boxes:
        for pt in b.get("problemTypes", []):
            for x in pt.get("descriptions", []):
                g = re.search(r"CWE-\d+", (x.get("cweId") or "") + " " + x.get("description",""))
                if g and g.group() not in cwes: cwes.append(g.group())
        for mt in b.get("metrics", []):
            for k, v in mt.items():
                if k.startswith("cvssV") and not cvss: cvss = str(v.get("baseScore",""))
    vp = "; ".join(f'{a.get("vendor","")} {a.get("product","")}' for a in cna.get("affected", [])[:4])
    return (i, st, cwes, cvss, vp, desc, cna.get("title",""))

# domain rules, first match wins; default = software
D = [
 ("hardware", r"\b(firmware|bios|uefi|bmc|baseboard|microcode|bootrom|secure boot rom|chipset|soc\b|cpu|processor|fpga|tpm|trustzone|rowhammer|speculative execution|side.channel attack|snapdragon|mediatek|qualcomm|unisoc|exynos|iot device|camera|printer|plc\b|scada|hmi\b)"),
 ("system", r"\b(linux kernel|in the linux|windows (kernel|win32k|ntfs|smb|print spooler|installer|shell|defender|hyper-v|server|10|11|7\b|xp|vista)|microsoft windows|win32k|mac ?os|os x|iphone os|\bios and ipados|ipados|watchos|tvos|android|chrome ?os|freebsd|openbsd|netbsd|solaris|hp-ux|aix|z/os|vxworks|qnx|red hat enterprise linux|ubuntu linux|debian linux|suse linux|hypervisor|vmware (esxi|workstation|fusion|tools)|esxi|xen\b|kvm\b|qemu|virtualbox|hyper-v|runc|containerd|docker (engine|desktop|daemon)|podman|systemd|sudo\b|polkit|glibc|gnu c library|bash\b|grub|util-linux|dbus|udev|cron\b|pam\b|selinux|apparmor|kernel.mode|kernel driver|device driver|\.sys driver|local privilege escalation|endpoint (agent|protection)|antivirus)"),
 ("protocol", r"\b(tls|ssl protocol|dtls|ipsec|ikev[12]|ssh protocol|bgp protocol|dns protocol|dnssec|http/2|http/3|quic|wpa[23]?|802\.11|bluetooth (specification|core)|kerberos protocol|cryptographic algorithm|padding oracle|sha-?1|md5|rsa|ecdsa|diffie|protocol (design )?(flaw|weakness))\b"),
 ("network", r"\b(router|switch(es)?|firewall|vpn|gateway|load balancer|access point|cisco|juniper|junos|fortinet|fortios|palo alto|pan-os|f5 |big-ip|netscaler|sonicwall|zyxel|d-link|tp-link|tenda|netgear|totolink|mikrotik|arista|aruba|huawei|draytek|linksys|modem)\b"),
 ("service", r"\b(cloud service|saas|azure|amazon web services|aws |google cloud|office 365|microsoft 365|exchange online|hosted service|cloud platform|managed service)\b"),
]
D = [("software", r"\bapplication\b.{0,60}\bfor android\b")] + D
D = [(n, re.compile(r, re.I)) for n, r in D]

# system controls: id, CWE set, wording fallback
C = [
 ("SC01", {119,120,121,122,124,125,126,127,129,131,787,788,805,806,823,824}, r"buffer (over|under)|out.of.bounds|heap overflow|stack overflow|memory corruption|off.by.one"),
 ("SC02", {415,416,476,590,672,761,762,763,825,843,908,909,824,457,665,401,404,772}, r"use.after.free|double free|null pointer|type confusion|uninitiali[sz]ed|memory leak|refcount|objects in memory|memory safety"),
 ("SC03", {128,189,190,191,192,193,194,195,196,197,369,680,681,682}, r"integer (over|under)flow|signedness|divide.by.zero|truncation error"),
 ("SC04", {250,264,266,267,268,269,270,271,272,273,274,276,277,278,279,281,282,283,284,285,639,648,732,862,863}, r"privilege|permission|access control|authori[sz]ation|sandbox escape"),
 ("SC05", {255,256,257,259,287,288,290,294,295,297,303,304,305,306,307,308,309,384,521,522,523,613,620,640,798}, r"authentication|password|credential|hard.coded|session"),
 ("SC06", {22,23,36,59,61,62,64,65,73,377,378,379,426,427,428,552}, r"symlink|symbolic link|directory traversal|path traversal|search path|hard link|temporary file"),
 ("SC07", {20,74,75,77,78,79,80,88,89,90,91,93,94,95,96,116,134,917,1321}, r"command injection|arbitrary command|code injection|format string|cross.site scripting|sql injection|input validation"),
 ("SC08", {362,363,364,366,367,368,412,413,667,662,820,821,833}, r"race condition|toctou|deadlock|locking"),
 ("SC09", {400,405,407,409,617,674,703,754,755,770,776,834,835}, r"denial of service|infinite loop|resource (exhaustion|consumption)|panic|crash"),
 ("SC10", {200,201,203,208,209,212,226,359,497,532,538,668,922}, r"information (leak|disclosure|exposure)|sensitive information|side.channel|read kernel memory"),
 ("SC11", {296,311,312,319,321,326,327,328,329,330,331,338,345,346,347,353,354,494,829,1188,353}, r"signature (verification|validation)|encrypt|certificate|integrity check|secure boot|downgrade"),
 ("SC12", {99,114,434,502,610,611,706,913,915,918}, r"deseriali[sz]|file upload|server.side request|xml external"),
]
CR = [(k, s, re.compile(r, re.I)) for k, s, r in C]
CWEMAP = {}
for k, s, _ in C:
    for n in s: CWEMAP.setdefault(n, k)

def classify(rec):
    i, st, cwes, cvss, vp, desc, title = rec
    if st != "PUBLISHED": return [i, st, "", "", "", "", "0"]
    text = f"{vp} | {title} | {desc}"
    dom = next((n for n, r in D if r.search(text)), "software")
    ctl, basis = "", ""
    for w in cwes:
        k = CWEMAP.get(int(w[4:]))
        if k: ctl, basis = k, "cwe"; break
    if not ctl:
        for k, _, r in CR:
            if r.search(desc) or r.search(title): ctl, basis = k, "text"; break
    if not ctl: ctl, basis = "SC00", "baseline-only"
    return [i, st, dom, ctl, basis, " ".join(cwes), cvss]

def work(p): return classify(parse(p))

if __name__ == "__main__":
    root, kevf, out = sys.argv[1:4]
    files = [os.path.join(a, f) for a, _, fs in os.walk(root) for f in fs if f.startswith("CVE-") and f.endswith(".json")]
    kev = {v["cveID"] for v in json.load(open(kevf))["vulnerabilities"]}
    rows = Pool().map(work, files, chunksize=500)
    rows.sort()
    with gzip.open(out, "wt", newline="") as f:
        w = csv.writer(f); w.writerow(["cve_id","state","domain","system_control","basis","cwes","cvss","kev"])
        for r in rows: w.writerow(r + [int(r[0] in kev)])
    print("records", len(rows))
