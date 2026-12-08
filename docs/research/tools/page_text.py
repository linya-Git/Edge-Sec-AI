import sys, re, urllib.request, html, os
url, fn = sys.argv[1], sys.argv[2]
req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0 (X11; Linux x86_64) Chrome/120"})
raw = urllib.request.urlopen(req, timeout=30).read().decode("utf-8","ignore")
raw = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", raw)
txt = re.sub(r"(?s)<[^>]+>", " ", raw)
txt = html.unescape(re.sub(r"\s+", " ", txt))
open(fn,"w").write(txt)
print(txt[:400])
