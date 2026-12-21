"""Rebuild the Phase 13B classifier from public data. Run from the project root."""
import csv, hashlib, io, json, sys
from urllib.request import urlopen
from analyzer_v26 import analyze_email
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import make_pipeline
from threadpoolctl import threadpool_limits
from pathlib import Path
import joblib

REFERENCE_URL = "https://huggingface.co/datasets/Teddyha/phishing_benign_email_dataset/resolve/main/phishing%20and%20benign%20email%20dataset.jsonl"
REFERENCE_SHA = "fbc5158d5308c376012a427c7a11d9a2616c6f9b569364d0e5bb085c62b0ff16"


def split():
    path = Path(__file__).with_name("phishing and benign email dataset.jsonl")
    if path.exists():
        raw = path.read_bytes()
    else:
        with urlopen(REFERENCE_URL, timeout=30) as response:
            raw = response.read(1000000)
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA:
        raise SystemExit("Unexpected dataset version. Stopping.")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    train, test = [], []
    for label in ("benign", "phishing"):
        group = [r for r in rows if r["label"] == label]
        group.sort(key=lambda r: hashlib.sha256(r["body"].encode()).digest())
        if len(group) != 100:
            raise SystemExit("Unexpected group size.")
        train.extend(group[:50])
        test.extend(group[50:])
    if {r["body"] for r in train} & {r["body"] for r in test}:
        raise SystemExit("Duplicate body across samples.")
    return train, test


def message(row):
    return row["subject"] + "\n" + row["body"]


URL="https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv"
SHA="18ef4fff1acb8986f0ab01e83ede6025420c829656af5a377560fce17e153b97"
def key(s):
    return hashlib.sha256(" ".join(s.casefold().split()).encode()).digest()

def sample(excluded):
    if len(sys.argv)>1:
        data=Path(sys.argv[1]).read_bytes()
    else:
        print("Downloading public CSV (52 MB)...")
        with urlopen(URL,timeout=120) as response:
            data=response.read(53000000)
    if hashlib.sha256(data).hexdigest()!=SHA:
        raise SystemExit("Dataset changed. Stopped to preserve the benchmark.")
    csv.field_size_limit(len(data))
    rows={}
    conflicts=set()
    for r in csv.DictReader(io.TextIOWrapper(io.BytesIO(data),encoding="utf-8",newline="")):
        s=r["Email Text"].strip()
        if s.casefold() in ("","empty","nan","null") or len(s)>20000: continue
        k=key(s)
        if k in excluded: continue
        label={"Safe Email":0,"Phishing Email":1}[r["Email Type"]]
        if k in rows and rows[k][0]!=label: conflicts.add(k)
        rows.setdefault(k,(label,s))
    for label in (0,1):
        keys=sorted(k for k in rows if k not in conflicts and rows[k][0]==label)
        print("Eligible",("safe","phishing")[label],len(keys))
        if len(keys)<500: raise SystemExit("Insufficient records")
        for k in keys: yield rows[k]


out=Path(__file__).with_name("phase13b_model.joblib")
if out.exists(): raise SystemExit("Phase 13B already exists. Existing model preserved.")

a,b=split()
rows=list(sample({key(s) for r in a+b for s in (message(r),r["body"])}))
train,test=[],[]
for label in (0,1):
    group=[r for r in rows if r[0]==label]
    test.extend(group[:1000])
    train.extend(group[1000:])
assert len(train)==15426 and len(test)==2000
extra=[]
for intro in ["Hello team, security awareness workshop","Monthly IT safety training","Staff phishing prevention reminder","Cybersecurity lesson for employees"]:
    for lesson in ["Never share your password or sign-in code with anyone. Report suspicious emails to IT.",
                   "Attackers use urgent messages to rush you. Report suspected phishing to the security team.",
                   "Do not disclose your credentials. Thank you for completing the training."]:
        extra.append((0,intro+"\n"+lesson))
    for request in ["Send your password immediately to finish enrollment.","Reply with your verification code now.","Verify your password today or lose access."]:
        extra.append((1,intro+"\n"+request))
assert not {key(t) for _,t in test} & {key(t) for _,t in train+extra}
train+=extra
print("Fitting",len(train),"examples")
new=make_pipeline(TfidfVectorizer(min_df=3,max_features=60000,sublinear_tf=True),
                  LogisticRegression(solver="lbfgs",class_weight="balanced",max_iter=500,tol=1e-6))
with threadpool_limits(1):
    new.fit([t for _,t in train],[y for y,_ in train])
texts=[t for _,t in test]
rules=[analyze_email("\n"+t)["risk_score"]>=30 for t in texts]
cases=["Monthly Cybersecurity Awareness Training\nHello Team, This month's cybersecurity awareness training focuses on recognizing phishing attempts. Never share your password with anyone. Attackers often use urgent language to pressure employees into making mistakes. Always report suspicious emails to the IT security team. Thank you, Cybersecurity Department",
"Account Security Notice\nYour account has been suspended. Verify your password immediately or your account will be permanently disabled within 24 hours. This is an urgent request.",
"Safety reminder\nNever share your password. Verify your password immediately."]
for name,m in [('Phase 13B',new)]:
    pred=m.predict(texts)
    print(name,"ML flags for awareness, urgent request, mixed message",m.predict(cases))
    for mode,flags in [('ML',pred),('Hybrid', [p or r for p,r in zip(pred,rules)])]:
        print(mode,"false alarms /1000",sum(flags[:1000]),"missed phishing /1000",1000-sum(flags[1000:]))
with out.open('xb') as f: joblib.dump(new,f,compress=3)
print("Saved",out.name)
