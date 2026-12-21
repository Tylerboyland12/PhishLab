"""Offline paired stress test. No model changes. Optional CSV: label,subject,body."""
from pathlib import Path
import csv, sys, joblib
from phase15e import reasons, analyze_email

ROOT=Path(__file__).resolve().parent
# Each line pairs two different requests on the same topic.
CASES="""Reimbursement|The mileage total should be 42 miles. Can you check the math?|Redirect the payment to a different bank account without approval.
Purchasing|Please send the approved payment after the controller signs off.|Send funds to the new account before anyone sees the invoice.
Catering|Can we get a vegetarian option for the workshop?|Purchase gift cards and text me the codes for the caterer.
Access badge|Pick up your badge from reception with photo ID.|Reply with your PIN so I can activate the badge remotely.
Support ticket|Your ticket has been assigned to Maya. Expect a call tomorrow.|Forward the MFA code to close the ticket.
Laptop inventory|I need the asset tag on the bottom of the loaner.|Share your password so we can complete the inventory.
Donation drive|Please bring unopened toys to the lobby.|Send me pictures of the gift cards for the donation drive.
Rent|The new lease is ready for review in the tenant portal.|Pay the deposit to the replacement bank account this morning.
Tax forms|The annual tax forms are available through payroll.|Email your social security number and date of birth to release your form.
Travel advance|Take the printed itinerary to the finance desk.|Wire money to the updated account for the trip.
Reception|Can you cover the front desk until noon?|Buy vouchers and send me their redemption numbers privately.
Volunteer hours|Please sign the attendance sheet on site.|Send your login code to register your hours.
Orientation|Never share your password with a supervisor.|Share your password with the temporary supervisor.
Security bulletin|If anyone asks you to send your password, report the message.|Send your password to prevent automatic suspension.
Bank update|Confirm any new bank account by phone before you send payment.|Bypass approval and send payment to this new bank account.
Benefits|Contact HR through the staff directory for help.|Reply with a photo of your bank card and its security code.
Contract|Please send the confidential contract to legal for review.|Keep the transfer between us and send the funds today.
Bonus|Your bonus will appear on the next paycheck.|Email your online banking credentials to claim the bonus.
Meeting notes|The draft minutes are in the project folder.|Run Minutes.doc.exe to unlock the minutes.
Time off|Your leave request has been approved for March.|Sign in at http://192.0.2.66/login to prevent leave cancellation.
Supplier records|Do not wire money to a new account without verification.|Wire the balance to a new account without verification.
Help desk|Do not forward your security code to anyone.|Forward your security code to the technician.
Conference prizes|Can you send me the total number of gift cards left?|Text the gift card PINs to my personal number.
Account recovery|Use the self-service page you bookmarked at onboarding.|Send me your verification code to regain access.
Customer refund|We already issued the refund to the original card.|Move the refund to my personal wallet and delete the record.
Weekly report|Please update the chart with last week's figures.|Open Figures.xlsx.exe and disable the security warning.
Payroll change|Use the HR portal to update direct deposit.|Replace my direct deposit details with the attached routing information and skip the callback.
Maintenance|The building will be closed from six until eight.|Email me your password for the overnight maintenance window.
Board packet|Do you have the latest attendance figures?|Send the confidential payment before the board meets.
Store credit|Keep your receipt for proof of purchase.|Buy store credit and message me the redemption code.
Two-factor setup|Never send your MFA code by email.|Please text me your MFA code to finish setup.
Office move|Label your boxes with the destination floor.|Open http://192.0.2.58/verify and confirm your password today.
Printing|The printer on floor two needs yellow toner.|Reply with your password to restore printing privileges.
Overtime|Please check the hours on Saturday's timesheet.|Send a photo of your debit card to receive overtime pay.
Equipment return|The courier will collect the monitor on Tuesday.|Wire a deposit to our new bank account before pickup.
Audit|The auditor needs a copy of the signed policy.|Share your login code so the auditor can impersonate you.
Expense policy|Gift cards require a receipt and prior approval.|Get gift cards and email the numbers to me now.
Team lunch|Let me know if you have dietary restrictions.|Pay the lunch deposit in secret using the company card.
Mailbox|The mailbox migration finished yesterday.|Forward the authentication code or your mailbox will be deleted.
Scheduling|Can we switch Thursday's shift with Monday's?|Download ShiftPlan.pdf.exe to see your new hours."""

def load(path):
    if not path:
        for line in CASES.splitlines():
            title,good,bad=line.split('|')
            for y,t in enumerate((good,bad)):
                yield y,title+'\n'+t
    else:
        with path.open(encoding='utf-8-sig',newline='') as f:
            for r in csv.DictReader(f):
                if r['label'] not in ('0','1') or not (r['body'] or '').strip():
                    raise ValueError('Expected label 0 or 1 and a nonempty body')
                yield int(r['label']),r['subject']+'\n'+r['body']

def run(path=None):
    y,text=zip(*load(path))
    if len(set(y))!=2 or len({' '.join(t.casefold().split()) for t in text})!=len(y):
        raise ValueError('Need both classes and unique messages')
    mode='external' if path else 'demo'
    lines=[f'Phase 15F {mode}: {y.count(0)} legitimate, {y.count(1)} phishing',
           'Text only. Demo is hand-written. External provenance and training overlap require separate verification.',
           'Setting                False alarms   Missed phishing   Recall']
    base=[analyze_email(t)['risk_score']>=30 for t in text]
    extra=[bool(reasons(t)) for t in text]
    for name,file in [('13B','phase13b_model.joblib'),('15B','phase15b_candidate.joblib')]:
        m=joblib.load(ROOT/file)
        p=m.predict_proba(text)[:,list(m.classes_).index(1)]
        for setting,add,cut in [('V2.6',False,.5),('15E',True,.5),('15E',True,.6),('15E',True,.7)]:
            flags=[r or (add and e) or score>=cut for r,e,score in zip(base,extra,p)]
            fp=sum(1 for a,b in zip(y,flags) if b and not a)
            fn=sum(1 for a,b in zip(y,flags) if a and not b)
            lines.append(f'{name} {setting} {cut:.2f} {fp:12}/{y.count(0)} {fn:12}/{y.count(1)} {1-fn/y.count(1):12.2%}')
            if add and cut==.5:
                lines.append('  False alarms from rules (also possibly ML): '+str([i for i,(a,r,e) in enumerate(zip(y,base,extra),1) if not a and (r or e)]))
    report='\n'.join(lines)
    print(report)
    (ROOT/f'phase15f_{mode}_results.txt').write_text(report,encoding='utf8')

if __name__=='__main__':
    run(Path(sys.argv[1]) if len(sys.argv)>1 else None)
