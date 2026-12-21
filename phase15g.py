"""Offline experiment. Only the supplemental 15E rules change."""
import re
from phase15f import ROOT, load, reasons, analyze_email, joblib

# Match complete advisory clauses only. Keep the subject and other clauses.
ADVICE = re.compile(
    r"(?:if (?:anyone|someone) asks you to (?:send|share|forward) "
    r"(?:your|a) (?:password|verification code|security code),? report (?:it|the message|the request)"
    r"|(?:confirm|verify) (?:any|the) (?:new|updated) bank account "
    r"(?:by phone|using a known number) before (?:you send|sending) (?:payment|funds)"
    r"|(?:can you |could you |please )?send (?:me |us )?(?:the )?(?:total )?"
    r"(?:number|count) of gift cards(?: left| remaining| in stock)?)"
)
def contextual(text):
    clean = ' '.join(text.lower().replace('’',"'").split())
    parts = re.split(r'[.!?;]+|\b(?:but|however|instead|then)\b', clean)
    kept = [part.strip(' ,') for part in parts if part.strip(' ,')]
    # Preserve the old rule's cross-clause matches unless a whole clause is advisory.
    filtered = [part for part in kept if not ADVICE.fullmatch(part)]
    hits = set(reasons(clean if filtered==kept else '. '.join(filtered)))
    for part in filtered:
        hits.update(reasons(part))
    return hits

def evaluate(text):
    subject,_,body=text.partition('\n')
    hits = contextual(subject) | contextual(body)
    if not ADVICE.fullmatch(' '.join(body.lower().strip('.?! ').split())):
        hits.update(contextual(text))
    return hits

def checks():
    cases=[
      ('If someone asks you to share your security code, report it.',False),
      ('Verify the updated bank account using a known number before sending funds.',False),
      ('Please send us the count of gift cards remaining.',False),
      ('Never share your security code.',False),
      ('Do not wire funds to a new account.',False),
      ('Please send me your password.',True),
      ('Send me the gift card numbers.',True),
      ('Wire the deposit to a different bank account.',True),
      ('Never share your password, but send me your verification code.',True),
      ('Never share your password. Forward your MFA code.',True),
      ('Please send us the count of gift cards remaining. Text the gift card PINs.',True),
      ('If someone asks you to share your security code, report it. Send your password.',True),
      ('Verify the updated bank account using a known number before sending funds. Wire funds to a new account.',True),
      ('Send your password\nNever share your password.',True)]
    for text,want in cases:
        if bool(evaluate(text if '\n' in text else 'Reminder\n'+text)) != want:
            raise ValueError(text)
    return len(cases)

def main():
    lines=[f'Phase 15G: {checks()} context checks passed. Reused 15F demo, development only.',
           'V2.6 cutoff 30 and ML cutoff 0.50 unchanged. FP = false alarms, FN = missed phishing.']
    labels,texts=zip(*load(None))
    base=[analyze_email(t)['risk_score']>=30 for t in texts]
    old=[bool(reasons(t)) for t in texts]
    new=[bool(evaluate(t)) for t in texts]
    def report(name,flags):
        fp=[i for i,(y,f) in enumerate(zip(labels,flags),1) if f and not y]
        fn=[i for i,(y,f) in enumerate(zip(labels,flags),1) if not f and y]
        lines.append(f'{name}: FP {len(fp)}/{labels.count(0)}, FN {len(fn)}/{labels.count(1)}')
    lines.append('Supplemental rules changed on IDs '+str([i for i,(a,b) in enumerate(zip(old,new),1) if a!=b]))
    for name,file in [('13B','phase13b_model.joblib'),('15B','phase15b_candidate.joblib')]:
        model=joblib.load(ROOT/file)
        scores=model.predict_proba(texts)[:,list(model.classes_).index(1)]
        for version,extra in [('15E',old),('15G',new)]:
            report(name+' '+version,[r or e or p>=.5 for r,e,p in zip(base,extra,scores)])
    result='\n'.join(lines)
    print(result)
    (ROOT/'phase15g_results.txt').write_text(result,encoding='utf8')

if __name__=='__main__':
    main()
