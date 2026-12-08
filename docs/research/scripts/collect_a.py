import json,os,re,time,subprocess,urllib.request,urllib.parse,datetime
OUT='/home/linya/桌面/workspace/research/raw'
UA='Mozilla/5.0 (X11; Linux x86_64) edge-sec-research'
TOK=None
try:
    TOK=subprocess.run(['gh','auth','token'],capture_output=True,text=True,timeout=10).stdout.strip() or None
except Exception:
    pass
TOK=TOK or os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
def get(url,t=25,api=False):
    h={'User-Agent':UA}
    if api:
        h['Accept']='application/vnd.github+json'
        if TOK:
            h['Authorization']='Bearer '+TOK
    return urllib.request.urlopen(urllib.request.Request(url,headers=h),timeout=t).read().decode('utf-8','replace')
print('query_date_utc',datetime.datetime.now(datetime.timezone.utc).isoformat(),'token',bool(TOK))
core_left=0
try:
    rl=json.loads(get('https://api.github.com/rate_limit',api=True))['resources']
    core_left=rl['core']['remaining']
    print('rate core',core_left,'search',rl['search']['remaining'])
except Exception as e:
    print('rate ERR',e)
REPOS='''cisagov/Malcolm Security-Onion-Solutions/securityonion kubearmor/KubeArmor Yamato-Security/hayabusa WithSecureLabs/chainsaw elastic/detection-rules projectdiscovery/naabu projectdiscovery/httpx projectdiscovery/nuclei-templates shadow1ng/fscan chaitin/xray DefectDojo/django-DefectDojo DependencyTrack/dependency-track greenbone/gvmd rapid7/metasploit-framework vulhub/vulhub OWASP-Benchmark/BenchmarkJava secureIT-project/CVEfixes airockchip/rknn_model_zoo mlc-ai/mlc-llm ARM-software/armnn Pelochus/ezrknn-llm microsoft/onnxruntime zeek/spicy westonbrown/Cyber-AutoAgent OTRF/Security-Datasets ProvenanceAnalytics/kairos FDUDSDE/MAGIC aya-rs/aya iovisor/bcc cilium/ebpf ntop/PF_RING xdp-project/xdp-tools cisagov/icsnpp-modbus DLVulDet/PrimeVul wagner-group/diversevul'''.split()
def lic_raw(r):
    for p in ['LICENSE','LICENSE.md','LICENSE.txt','COPYING','LICENSE-APACHE']:
        try:
            txt=get('https://raw.githubusercontent.com/'+r+'/HEAD/'+p,15)
            return p+': '+next((l.strip() for l in txt.splitlines() if l.strip()),'')[:60]
        except Exception:
            pass
    return 'n/a'
def html_stats(r):
    h=get('https://github.com/'+r,25)
    m=re.search(r'id="repo-stars-counter-star"[^>]*title="([0-9,]+)"',h) or re.search(r'title="([0-9,]+)"[^>]*id="repo-stars-counter-star"',h)
    stars=m.group(1).replace(',','') if m else '?'
    upd='?'
    try:
        a=get('https://github.com/'+r+'/commits.atom',20)
        u=re.search(r'<entry>.*?<updated>([^<]+)</updated>',a,re.S)
        upd=u.group(1) if u else '?'
    except Exception:
        pass
    return stars,upd,('ARCHIVED' if 'This repository has been archived' in h else '')
print('## REPOS (repo | stars | last_push | license | src | note)')
for r in REPOS:
    try:
        if core_left>2:
            d=json.loads(get('https://api.github.com/repos/'+r,api=True)); core_left-=1
            print(' | '.join(map(str,[d['full_name'],d['stargazers_count'],d['pushed_at'],(d.get('license') or {}).get('spdx_id'),'api','ARCHIVED' if d.get('archived') else '',(d.get('description') or '')[:80]])))
        else:
            s,u,a=html_stats(r)
            print(' | '.join([r,s,u,lic_raw(r),'html',a]))
    except Exception as e:
        print(r,'| ERROR',str(e)[:80])
SEARCH=['llm soc alert triage','ai soc agent','llm penetration testing agent','graph neural network intrusion detection','zeek dicom','hl7 dicom security','rk3588 security','medical device network security','provenance graph intrusion detection','lightweight network intrusion detection']
for q in SEARCH:
    try:
        d=json.loads(get('https://api.github.com/search/repositories?'+urllib.parse.urlencode({'q':q,'sort':'stars','order':'desc','per_page':6}),api=True))
        print('## search:',q,'| total',d.get('total_count'))
        for it in d.get('items',[]):
            print('   ',' | '.join(map(str,[it['full_name'],it['stargazers_count'],it['pushed_at'][:10],(it.get('license') or {}).get('spdx_id'),(it.get('description') or '')[:90]])))
    except Exception as e:
        print('## search:',q,'ERR',e)
    time.sleep(7)
def show(url,pat,maxl=60):
    try:
        t=get(url,30)
    except Exception as e:
        print('ERR',url,e); return
    open(os.path.join(OUT,re.sub(r'[^A-Za-z0-9]+','_',url)[-70:]+'.txt'),'w').write(t)
    lines=t.splitlines(); n=0
    print('#### ',url,'lines',len(lines))
    for l in lines:
        if re.search(pat,l,re.I):
            print('   ',l.strip()[:230]); n+=1
            if n>=maxl: break
show('https://raw.githubusercontent.com/airockchip/rknn-llm/HEAD/README.md',r'RK3588|TTFT|tokens?/s|memory|w8a8|w4a16|release|version|support',90)
show('https://raw.githubusercontent.com/airockchip/rknn_model_zoo/HEAD/README.md',r'RK3588|fps|version|support',50)
show('https://raw.githubusercontent.com/airockchip/rknn-toolkit2/HEAD/README.md',r'version|RK3588|python|onnx|v2\.|release|support|platform',50)
try:
    h=get('https://github.com/airockchip/rknn-toolkit2/tree/master/doc',30)
    print('#### toolkit2 doc files:',sorted(set(re.findall(r'doc/([A-Za-z0-9_.\-]+\.(?:pdf|md))',h)))[:40])
except Exception as e:
    print('doc ERR',e)
DS={'CICIDS2017':'https://www.unb.ca/cic/datasets/ids-2017.html','CSE-CIC-IDS2018':'https://www.unb.ca/cic/datasets/ids-2018.html','CICIoMT2024':'https://www.unb.ca/cic/datasets/iomt-dataset-2024.html','UNSW-NB15':'https://research.unsw.edu.au/projects/unsw-nb15-dataset','TON_IoT':'https://research.unsw.edu.au/projects/toniot-datasets','NF-UQ-NIDS':'https://staff.itee.uq.edu.au/marius/NIDS_datasets/','OWASP_Benchmark':'https://owasp.org/www-project-benchmark/','Juliet_C':'https://samate.nist.gov/SARD/test-suites/112','Juliet_Java':'https://samate.nist.gov/SARD/test-suites/111','LANL_2015':'https://csr.lanl.gov/data/cyber1/','DARPA_TC':'https://github.com/darpa-i2o/Transparent-Computing','CTU13':'https://www.stratosphereips.org/datasets-ctu13','HAI':'https://github.com/icsdataset/hai','WUSTL_EHMS':'https://www.cse.wustl.edu/~jain/ehms/index.html','CICIDS2017_fixed_WTMC2021':'https://intrusion-detection.distrinet-research.be/WTMC2021/','Security_Datasets':'https://github.com/OTRF/Security-Datasets'}
print('## DATASET LINKS')
for k,u in DS.items():
    try:
        resp=urllib.request.urlopen(urllib.request.Request(u,headers={'User-Agent':UA}),timeout=25)
        body=resp.read(300000).decode('utf-8','replace')
        tt=re.search(r'<title[^>]*>(.*?)</title>',body,re.S|re.I)
        print(k,'|',resp.status,'|',resp.geturl(),'|',(' '.join(tt.group(1).split())[:90] if tt else ''))
        txt=' '.join(re.sub(r'<[^>]+>',' ',re.sub(r'(?s)<script.*?</script>|<style.*?</style>','',body)).split())
        for m in list(re.finditer(r'.{0,90}(licen[sc]e|\d+(\.\d+)? ?GB|million|records|cite).{0,90}',txt,re.I))[:4]:
            print('     >',m.group(0)[:200])
    except Exception as e:
        print(k,'| ERR',str(e)[:90])
