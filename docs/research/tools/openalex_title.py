import json, sys, urllib.parse, urllib.request, os, time
def get(url):
    req = urllib.request.Request(url, headers={"User-Agent":"research-scan/0.1 (mailto:research@example.org)"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode())
os.makedirs("research/raw/openalex", exist_ok=True)
for q in sys.argv[1:]:
    filt = f"title.search:{q},from_publication_date:2022-01-01"
    params = {"filter": filt, "sort": "publication_date:desc", "per-page": "8"}
    url = "https://api.openalex.org/works?" + urllib.parse.urlencode(params)
    try: d = get(url)
    except Exception as e:
        print(f"\n== {q} == ERROR {e}"); continue
    fn = "research/raw/openalex/t_" + "".join(c if c.isalnum() else "_" for c in q)[:70] + ".json"
    json.dump(d, open(fn,"w"))
    print(f"\n== {q} == (total {d.get('meta',{}).get('count')})")
    for w in d.get("results", [])[:6]:
        src = ((w.get("primary_location") or {}).get("source") or {}).get("display_name") or "-"
        print(f"{w.get('publication_year')} | {w.get('cited_by_count')}c | {src[:32]} | {w.get('title','')[:105]}")
        print(f"    {w.get('doi') or '-'}")
