#!/usr/bin/env python3
"""Map every CVE record to one weakness family.

Usage:
  git clone --depth 1 --no-checkout https://github.com/CVEProject/cvelistV5.git repo
  pip install cwe2
  curl -o kev.json https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
  python3 classify_cves.py repo kev.json out_dir
"""
import collections, csv, glob, gzip, io, json, os, re, subprocess, sys
import xml.etree.ElementTree as ET
import cwe2

FAMILY = {
 "F01": ("Memory safety", [119,416,415,476,825,824,763,843,908,457,134,822,823,761,762,590]),
 "F02": ("Numeric and calculation", [682,190,191,369,681,189,1335]),
 "F03": ("Server-side injection", [74,77,78,88,89,90,91,93,94,95,113,643,917,943,1236,1336]),
 "F04": ("Cross-site scripting", [79,80]),
 "F05": ("Web request and trust boundary", [352,918,601,1021,346,942,444,441,345]),
 "F06": ("Path, file and search order", [22,23,36,59,73,426,427,428,434,706,610]),
 "F07": ("Deserialization and object manipulation", [502,915,913,1321,470]),
 "F08": ("Authentication and session", [287,255,306,307,384,521,522,613,620,640,798,1390,1391,1392,259,288,290,294,304,305,308,309]),
 "F09": ("Authorization and privilege", [284,285,264,862,863,639,269,732,276,250,266,267,268,270,282,283,425,566]),
 "F10": ("Information exposure", [200,201,203,209,532,538,540,552,668,497,359]),
 "F11": ("Cryptography and data protection", [310,311,312,319,326,327,330,331,338,347,295,297,916,325,328,321,320,757]),
 "F12": ("Input validation (generic)", [20,19,129,1284,1285,1286,1287,1289,178,707,116,172,138]),
 "F13": ("Resource exhaustion and lifecycle", [400,399,401,404,405,407,409,770,771,772,775,834,835,674,1333,617,664,789]),
 "F14": ("Concurrency and timing", [362,361,367,667,662,833]),
 "F15": ("Logic, error handling and workflow", [703,754,755,252,697,670,691,840,841,388,254,371,693,710,799,837]),
 "F16": ("Configuration, defaults and leftovers", [16,17,1188,453,489,912,1174,942]),
 "F17": ("Supply chain and malicious code", [506,494,829,830,1104,1357,1395]),
 "F18": ("Hardware and firmware design", [1191,1194,1209,1220,1231,1233,1234,1247,1256,1260,1262,1271,1272,1300,1342]),
 "F19": ("AI and model-specific", [1426,1427,1434,1039]),
}
ROOT = {c: f for f, (_, ids) in FAMILY.items() for c in ids}
GENERIC = {"F12", "F15", "F20"}

def parents():
    base = os.path.dirname(cwe2.__file__)
    path = glob.glob(base + "/**/cwec_*.xml", recursive=True)[0]
    out = collections.defaultdict(list)
    for w in ET.parse(path).getroot().iter():
        if w.tag.endswith("}Weakness"):
            for r in w.iter():
                if r.tag.endswith("}Related_Weakness") and r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000":
                    out[int(w.get("ID"))].append(int(r.get("CWE_ID")))
    return out

PARENT = parents()

def family_of_cwe(c):
    queue, seen = [c], set()
    while queue:
        x = queue.pop(0)
        if x in ROOT: return ROOT[x]
        if x not in seen:
            seen.add(x); queue += PARENT.get(x, [])
    return "F20"

# Ordered: first match wins. Used only when a record has no usable CWE.
KEYWORDS = [(f, re.compile(p, re.I)) for f, p in [
 ("F19", r"prompt injection|large language model|\bLLM\b"),
 ("F17", r"malicious (code|package|version)|backdoor|supply.chain|trojan"),
 ("F04", r"cross.site scripting|\bXSS\b|script injection"),
 ("F05", r"cross.site request forgery|\bCSRF\b|server.side request forgery|\bSSRF\b|open redirect|URI redirection|URL redirect|hijack.{0,20}click|clickjack|request smuggling|spoof"),
 ("F03", r"sql injection|command injection|code injection|execute arbitrary (sql|code|commands|php|shell)|shell metacharacter|\beval\b|remote file inclusion|\bXXE\b|XML external entit|\binjection\b|template injection|CRLF"),
 ("F06", r"directory traversal|path traversal|\.\./|\.\. \(dot dot\)|symlink|symbolic link|arbitrary files?|file upload|untrusted search path|DLL (hijack|preload|planting)"),
 ("F07", r"deserializ|unserializ|prototype pollution"),
 ("F01", r"buffer (overflow|overrun|over.?read)|overflow|use.after.free|double free|memory (corruption|safety)|out.of.bounds|null (pointer )?dereference|format string|type confusion|dangling|uninitiali[sz]ed|KASAN|slab-|segmentation fault|segfault"),
 ("F02", r"integer (overflow|underflow|signedness)|divide.by.zero|division by zero|off.by.one"),
 ("F14", r"race condition|\bracy\b|data race|TOCTOU|time.of.check|deadlock"),
 ("F11", r"encrypt|cryptograph|certificate|cleartext|plaintext|weak (hash|random|cipher)|predictable|random number|man.in.the.middle|signature verification|\bSSL\b|\bTLS\b"),
 ("F08", r"authenticat|password|credential|session (fixation|hijack|id)|log ?in without|hard.?coded|brute.force"),
 ("F09", r"privilege|permission|authori[sz]|access control|access restriction|bypass .{0,40}(restriction|protection|security)|gain (root|admin)|sandbox escape|IDOR"),
 ("F13", r"denial.of.service|\bDoS\b|resource (consumption|exhaustion)|memory leak|ref(erence )?count (leak|imbalance)|refcount leak|\boops\b|kernel panic|floating point exception|infinite (loop|recursion)|crash|hang"),
 ("F10", r"(obtain|disclos|expos|leak|read)\w* .{0,40}(information|data)|information (disclosure|leak|exposure)|sensitive"),
 ("F16", r"misconfigur|default (configuration|setting)|insecure default|debug"),
 ("F12", r"input validation|improper(ly)? (validat|sanitiz|check)|not (properly )?(validate|sanitize|verify|check|handle|restrict)|crafted|malformed"),
]]

UNDISCLOSED = re.compile(r"unspecified|unknown (vector|impact|vulnerab)|remote code execution vulnerability", re.I)

def texts(container):
    for pt in container.get("problemTypes", []):
        for d in pt.get("descriptions", []):
            yield d.get("cweId", ""), d.get("description", "")

def classify(rec):
    cont = rec.get("containers", {})
    cna = cont.get("cna", {})
    cwes, words = [], []
    for c in [cna] + cont.get("adp", []):
        for cid, desc in texts(c):
            found = re.findall(r"CWE-(\d+)", cid or "") or re.findall(r"CWE-(\d+)", desc)
            cwes += [int(x) for x in found]
            words.append(desc)
    cwes = list(dict.fromkeys(cwes))
    if cwes:
        fams = [family_of_cwe(c) for c in cwes]
        best = next((f for f in fams if f not in GENERIC), fams[0])
        if best != "F20": return best, "cwe", cwes
    words += [d.get("value", "") for d in cna.get("descriptions", [])]
    words.append(cna.get("title", ""))
    text = " ".join(words)
    for fam, rx in KEYWORDS:
        if rx.search(text): return fam, "keyword", cwes
    if cwes: return "F20", "cwe", cwes
    if "In the Linux kernel" in text: return "U2", "none", cwes
    if UNDISCLOSED.search(text): return "U1", "none", cwes
    return "U0", "none", cwes

def main(repo, kevfile, outdir):
    kev = {v["cveID"] for v in json.load(open(kevfile))["vulnerabilities"]}
    ls = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "HEAD"], capture_output=True, text=True, check=True).stdout
    shas = [l.split()[2] for l in ls.splitlines() if re.search(r"/CVE-\d{4}-\d+\.json$", l)]
    head = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%H %cI"], capture_output=True, text=True).stdout.strip()
    open(outdir + "/shas.tmp", "w").write("\n".join(shas) + "\n")
    proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=open(outdir + "/shas.tmp"), stdout=subprocess.PIPE)
    rows, rejected = [], 0
    for _ in shas:
        size = int(proc.stdout.readline().split()[2])
        rec = json.loads(proc.stdout.read(size)); proc.stdout.read(1)
        meta = rec["cveMetadata"]
        if meta.get("state") != "PUBLISHED":
            rejected += 1; continue
        cid = meta["cveId"]
        fam, how, cwes = classify(rec)
        rows.append((cid, int(cid.split("-")[1]), fam, how, ";".join(f"CWE-{c}" for c in cwes), "Y" if cid in kev else "N"))
    os.remove(outdir + "/shas.tmp")
    rows.sort(key=lambda r: (r[1], int(r[0].split("-")[2])))
    with gzip.open(outdir + "/cve_family_map.csv.gz", "wt", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["cve_id", "id_year", "family", "family_name", "method", "cwes", "kev", "url"])
        for cid, yr, fam, how, cw, k in rows:
            name = FAMILY.get(fam, ({"F20": "Other CWE", "U0": "Unclassified",
                                      "U1": "Weakness not disclosed", "U2": "Kernel fix, weakness not stated"}.get(fam),))[0]
            w.writerow([cid, yr, fam, name, how, cw, k, "https://www.cve.org/CVERecord?id=" + cid])
    era = lambda y: "1999-2009" if y <= 2009 else "2010-2019" if y <= 2019 else "2020-2026"
    stats = {"source": head, "records": len(shas), "rejected": rejected, "published": len(rows),
             "kev_total": len(kev), "kev_matched": sum(r[5] == "Y" for r in rows),
             "method": collections.Counter(r[3] for r in rows),
             "era": collections.Counter(era(r[1]) for r in rows),
             "years": collections.Counter(r[1] for r in rows),
             "family_era": collections.Counter(f"{r[2]}|{era(r[1])}" for r in rows),
             "family_kev": collections.Counter(r[2] for r in rows if r[5] == "Y")}
    json.dump(stats, open(outdir + "/cve_stats.json", "w"), indent=1)
    print(json.dumps(stats))

if __name__ == "__main__":
    main(*sys.argv[1:])
