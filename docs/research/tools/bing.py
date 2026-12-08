import sys, re, html, urllib.parse, urllib.request
q=sys.argv[1]
url="https://www.bing.com/search?q="+urllib.parse.quote(q)+"&count=10"
req=urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36","Accept-Language":"en-US,en;q=0.9"})
raw=urllib.request.urlopen(req,timeout=25).read().decode("utf-8","ignore")
items=re.findall(r'<li class="b_algo".*?</li>', raw, re.S)
print(f"QUERY: {q}  (results: {len(items)})")
for it in items[:6]:
    m=re.search(r'<h2[^>]*>.*?<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', it, re.S)
    if not m: continue
    link=html.unescape(m.group(1)); title=html.unescape(re.sub("<[^>]+>","",m.group(2)))
    sn=re.search(r'<p[^>]*>(.*?)</p>', it, re.S)
    snippet=html.unescape(re.sub("<[^>]+>","",sn.group(1)))[:160] if sn else ""
    print(f"- {title}\n  {link}\n  {snippet}")
