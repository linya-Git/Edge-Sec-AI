import sys,re
fn=sys.argv[1]; kws=sys.argv[2].split(",")
t=open(fn,errors="ignore").read()
sents=re.split(r"(?<=[.!?])\s+|\|",t)
seen=set()
for s in sents:
    s=s.strip()
    if len(s)<15 or s in seen: continue
    if any(k.lower() in s.lower() for k in kws):
        seen.add(s); print("-",s[:260])
        if len(seen)>=int(sys.argv[3] if len(sys.argv)>3 else 8): break
