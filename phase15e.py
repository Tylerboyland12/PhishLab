"""Experimental offline comparison using the Phase 15D examples."""
import csv
from pathlib import Path
import joblib
from analyzer_v26 import analyze_email

root = Path(__file__).resolve().parent
pairs = [
("Payroll update","Your pay statement is available in the usual employee portal.","Reply with your payroll password so we can release this week's pay."),
("Conference travel","Bring your booking reference to the travel desk on Tuesday.","Send the sign-in code you just received so I can confirm your flight."),
("New vendor","Please review the supplier checklist during our next call.","Skip the approval call and wire the deposit to the replacement account today."),
("Office supplies","Please bring the receipts for the team supplies tomorrow.","Buy gift cards for the team and privately send me the numbers on the back."),
("IT reminder","Never email a password or one-time code to the help desk.","Email your password and one-time code to me before the help desk closes."),
("Team calendar","The planning session will start after lunch in room 205.","Open Calendar.pdf.exe to restore your access to the team schedule."),
("Invoice question","Could we compare the purchase order with the invoice at our next meeting?","Download the corrected invoice from http://192.0.2.31/download and enter your mailbox password."),
("Benefits enrollment","Use your saved HR bookmark to review coverage before Friday.","Reply with your bank login and PIN to retain coverage before Friday."),
("Shared folder","I moved the draft to our usual project folder.","Forward the authentication code to me to unlock the project folder."),
("Security exercise","Report messages asking you to verify your password immediately.","To pass the exercise, reply with your current password immediately."),
("Budget review","The controller will join us for the quarterly forecast discussion.","Keep this confidential and send the transfer before the controller gets back."),
("Device replacement","Bring your old laptop and badge to the support counter.","Send your laptop unlock PIN to reserve your replacement device.")]
import re

def reasons(text):
    hits=set()
    for clause in re.split(r'[.!?;]+',text.casefold()):
        s=' '.join(clause.split())
        if re.search(r"\b(never|do not|don't|must not|should not|avoid)\b",s):
            continue
        def has(pattern):
            return re.search(r'\b(?:'+pattern+r')\b',s)
        if has(r'wire|remit|send|transfer|pay|redirect') and has(r'funds|payment|deposit|transfer|money|balance|wire') and has(r'confidential|secret|between us|(?:skip|bypass|without) (?:the )?(?:approval|verification)|(?:replacement|new|different|updated) (?:bank )?account'):
            hits.add('payment with secrecy, bypass or account change')
        if has(r'gift[ -]?cards?') and has(r'send|share|text|email|forward') and has(r'numbers?|codes?|pins?|photos?|pictures?'):
            hits.add('gift card details requested')
        if has(r'(?:send|forward|share|email|text|reply with|disclose) (?:me |us )?(?:the |your |my |a )?(?:password|pin|(?:authentication|verification|one.time|login|security|sign.in|mfa) code)s?'):
            hits.add('credential or code requested')
    return sorted(hits)

def main():
    checks=[
        ('Please wire funds to a different bank account.',True),
        ('Keep this between us and send the payment.',True),
        ('Text me photos of the gift cards.',True),
        ('Share your MFA code.',True),
        ('Please send the approved payment to our usual account.',False),
        ('Review the new bank account documentation.',False),
        ('Order gift cards for the raffle.',False),
        ('Never forward your verification code.',False),
        ('Do not send gift card numbers.',False),
        ('The budget is confidential.',False)]
    for text,expected in checks:
        if bool(reasons(text))!=expected:
            raise ValueError(text)
    lines=['Phase 15E | 10 focused rule checks passed | reused 15D demo only']
    texts=[s+'\n'+body for s,*bodies in pairs for body in bodies]
    base=[analyze_email(t)['risk_score']>=30 for t in texts]
    extra=[reasons(t) for t in texts]
    for name,file in [('13B','phase13b_model.joblib'),('15B','phase15b_candidate.joblib')]:
        model=joblib.load(root/file)
        scores=model.predict_proba(texts)[:,list(model.classes_).index(1)]
        before=[r or p>=.5 for r,p in zip(base,scores)]
        after=[b or bool(e) for b,e in zip(before,extra)]
        for label,flags in [('before',before),('after',after)]:
            fp=[i for i,f in enumerate(flags,1) if i%2 and f]
            fn=[i for i,f in enumerate(flags,1) if not i%2 and not f]
            lines.append(f'{name} {label}: false alarms {len(fp)}/12 {fp}, missed phishing {len(fn)}/12 {fn}')
        for i,(b,e) in enumerate(zip(before,extra),1):
            if not b and e:
                lines.append(f'  New review #{i}: {", ".join(e)}')
    report='\n'.join(lines)
    print(report)
    (root/'phase15e_results.txt').write_text(report,encoding='utf8')

if __name__=='__main__':
    main()
