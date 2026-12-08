import json, sys, urllib.parse, urllib.request, os

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent":"research-scan/0.1 (mailto:research@example.org)"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode())

queries = sys.argv[1:]
os.makedirs("research/raw/openalex", exist_ok=True)
for q in queries:
    params = {"search": q, "filter": "from_publication_date:2023-01-01",
              "sort": "cited_by_count:desc", "per-page": "10"}
    url = "https://api.openalex.org/works?" + urllib.parse.urlencode(params)
    try:
        d = get(url)
    except Exception as e:
        print(f"\n== {q} ==\nERROR {e}"); continue
    fn = "research/raw/openalex/" + "".join(c if c.isalnum() else "_" for c in q)[:80] + ".json"
    json.dump(d, open(fn,"w"))
    print(f"\n== {q} == (total {d.get('meta',{}).get('count')})")
    for w in d.get("results", [])[:8]:
        loc = w.get("primary_location") or {}
        src = (loc.get("source") or {}).get("display_name") or "-"
        print(f"{w.get('publication_year')} | {w.get('cited_by_count')}c | {src[:34]} | {w.get('title','')[:110]}")
        print(f"    DOI: {w.get('doi') or '-'}")
