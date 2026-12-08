import json,time,urllib.request,urllib.parse,urllib.error,xml.etree.ElementTree as ET
UA='Mozilla/5.0 edge-sec-research (mailto:research@example.org)'
def get(url,t=40):
    return urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':UA}),timeout=t).read().decode('utf-8','replace')
ns={'a':'http://www.w3.org/2005/Atom','x':'http://arxiv.org/schemas/atom'}
DATE=' AND submittedDate:[202301010000 TO 202612312359]'
Q={'edge_lightweight_nids':'abs:"intrusion detection" AND abs:lightweight AND abs:edge','nids_compression':'abs:"intrusion detection" AND (abs:quantization OR abs:pruning OR abs:distillation)','gnn_nids':'abs:"graph neural network" AND abs:"intrusion detection" AND abs:flow','nids_generalization':'abs:"intrusion detection" AND (abs:"cross-dataset" OR abs:generalization)','provenance_hids':'abs:"provenance graph" AND abs:"intrusion detection"','llm_pentest':'abs:"penetration testing" AND (abs:LLM OR abs:"large language model")','llm_exploit':'abs:vulnerabilities AND abs:exploit AND abs:agents AND abs:LLM','vuldet_lm':'abs:"vulnerability detection" AND abs:"language models" AND abs:benchmark','sec_kg':'abs:"knowledge graph" AND abs:cybersecurity AND abs:vulnerability','iomt_ids':'(abs:IoMT OR abs:"medical devices" OR abs:hospital) AND abs:"intrusion detection"','llm_soc':'(abs:"security operations" OR abs:"alert triage") AND abs:LLM','ebpf_security':'abs:eBPF AND (abs:security OR abs:detection)','online_fl_ids':'abs:"intrusion detection" AND (abs:"federated learning" OR abs:"concept drift")','nids_dataset_flaws':'abs:"intrusion detection" AND abs:dataset AND (abs:flaws OR abs:errors OR abs:pitfalls)','rk3588':'all:RK3588'}
print('## ARXIV (2023-2026)')
for k,q in Q.items():
    url='http://export.arxiv.org/api/query?'+urllib.parse.urlencode({'search_query':q+DATE,'start':0,'max_results':6,'sortBy':'relevance'})
    try:
        root=ET.fromstring(get(url))
    except Exception as e:
        print('##',k,'ERR',e); time.sleep(5); continue
    print('##',k)
    for e in root.findall('a:entry',ns):
        t=' '.join(e.find('a:title',ns).text.split())
        au=[a.find('a:name',ns).text for a in e.findall('a:author',ns)]
        jr=e.find('x:journal_ref',ns); cm=e.find('x:comment',ns)
        print('-',e.find('a:published',ns).text[:10],'|',e.find('a:id',ns).text.split('/abs/')[-1],'|',t[:150],'|',', '.join(au[:3])+(' et al.' if len(au)>3 else ''),'| jr=',(jr.text.strip()[:70] if jr is not None and jr.text else ''),'| cm=',(' '.join(cm.text.split())[:90] if cm is not None and cm.text else ''))
    time.sleep(3.5)
TITLES=['PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing','LLM Agents can Autonomously Exploit One-day Vulnerabilities','Teams of LLM Agents can Exploit Zero-Day Vulnerabilities','Vulnerability Detection with Code Language Models: How Far Are We?','DiverseVul: A New Vulnerable Source Code Dataset for Deep Learning Based Vulnerability Detection','Kairos: Practical Intrusion Detection and Investigation using Whole-system Provenance','MAGIC: Detecting Advanced Persistent Threats via Masked Graph Representation Learning','FLASH: A Comprehensive Approach to Intrusion Detection via Provenance Graph Representation Learning','Orthrus: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems','Dos and Donts of Machine Learning in Computer Security','AI/ML for Network Security: The Emperor has no Clothes','E-GraphSAGE: A Graph Neural Network based Intrusion Detection System for IoT','Anomal-E: A self-supervised network intrusion detection system based on graph neural networks','Jbeil: Temporal Graph-Based Inductive Learning to Infer Lateral Movement in Evolving Enterprise Networks','Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study','Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes','Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection','Realtime Robust Malicious Traffic Detection via Frequency Domain Analysis','HorusEye: A Realtime IoT Malicious Traffic Detection Framework using Programmable Switches','ET-BERT: A Contextualized Datagram Representation with Pre-training Transformers for Encrypted Traffic Classification','Towards a Standard Feature Set for Network Intrusion Detection System Datasets','CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from Open-Source Software','Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models','CICIoMT2024: A benchmark dataset for multi-protocol security assessment of IoMT','TON_IoT telemetry dataset: a new generation dataset of IoT and IIoT for data-driven intrusion detection systems','UNSW-NB15: a comprehensive data set for network intrusion detection systems','Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization','Large Language Models for Cyber Security: A Systematic Literature Review','SecureBERT: A Domain-Specific Language Model for Cybersecurity']
FIELDS='title,year,venue,externalIds,authors,abstract'
def s2(t):
    for i in range(4):
        try:
            d=json.loads(get('https://api.semanticscholar.org/graph/v1/paper/search/match?'+urllib.parse.urlencode({'query':t,'fields':FIELDS}),30))
            return d['data'][0]
        except urllib.error.HTTPError as e:
            if e.code==404: return None
            time.sleep(6*(i+1))
        except Exception:
            time.sleep(5)
    return None
def crossref(t):
    try:
        it=json.loads(get('https://api.crossref.org/works?'+urllib.parse.urlencode({'query.bibliographic':t,'rows':1}),30))['message']['items'][0]
        return {'title':(it.get('title') or [''])[0],'doi':it.get('DOI'),'venue':(it.get('container-title') or [''])[0],'year':(it.get('issued',{}).get('date-parts') or [[None]])[0][0],'authors':[(a.get('given','')+' '+a.get('family','')).strip() for a in it.get('author',[])][:4]}
    except Exception as e:
        return {'err':str(e)[:60]}
print('## PAPER METADATA')
for t in TITLES:
    p=s2(t)
    if p:
        ex=p.get('externalIds') or {}
        au=[a['name'] for a in (p.get('authors') or [])]
        print('* S2 |',p.get('title'),'|',p.get('year'),'|',p.get('venue'),'| DOI',ex.get('DOI'),'| arXiv',ex.get('ArXiv'),'|',', '.join(au[:4])+(' et al.' if len(au)>4 else ''))
        print('   ABS:',' '.join((p.get('abstract') or '').split())[:520])
    else:
        print('* CR |',t,'->',crossref(t))
    time.sleep(3.2)
