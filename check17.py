from analyzer_v26 import analyze_email
for host,expected in [('company.example',0),('phishlab.example',0),('mail.phishlab.example',0),('SecureBank.example',0),('phish1ab.example',30),('phishlaab.example',25),('phishlb.example',25),('phishlba.example',25),('phishlab.example.other.example',35),('account-security.example',5),('myc0mpany.example',30),('phish-lab.example',25)]:
    result=analyze_email("Meeting","manager@"+host)
    assert result["sender_score"]==expected,(host,result["sender_warnings"])
print("Passed 12 sender checks")
from analyzer_v26 import analyze_email
ip="http://192.0.2.15"
for link,points in [(ip+"/download",30),(ip+"/docs",15),(ip+"/%6Cogin",30),(ip+"/docs?next=/download",15),("https://192.0.2.15/download",15),(ip+"/download "+ip+"/login",30),(ip+"/docs https://192.0.2.15/login",15),("Never share your password.",0)]:
    assert analyze_email(link)["url_score"]==points,link
print("Passed 8 URL checks")
from streamlit.testing.v1 import AppTest
from unittest.mock import patch
import tempfile, pathlib, streamlit as st, phishlab_ai as base, phishlab_ai_v23 as ai, phase17_db as db
with tempfile.TemporaryDirectory() as d,patch.object(base,'request',side_effect=ConnectionRefusedError()) as conn,patch.object(ai,'request',return_value={'done':True,'response':'{"topic":"document"}'}),patch.object(st,'download_button',wraps=st.download_button) as dl:
 db.DB_PATH=pathlib.Path(d)/'test.db'
 for i,(msg,expected) in enumerate([('Your account has been suspended. Verify your password immediately or your account will be permanently disabled within 24 hours. This is an urgent request.','Offline'),('Financial_Report.pdf.exe before the meeting','double extension'),('Please review the document at http://192.0.2.15/download','unencrypted HTTP'),('Weekly team meeting','a digit resembles a letter')]):
    a=AppTest.from_file('phishlab_phase17.py',default_timeout=30).run()
    if i==3: a.text_input[1].set_value("manager@myc0mpany.example")
    a.text_area[0].set_value(msg)
    a.button[0].click().run()
    assert not a.exception
    if i:
        next(b for b in a.button if b.label=='Generate AI Analysis').click().run()
    data=str(next(c.kwargs['data'] for c in reversed(dl.call_args_list) if 'Security Report' in c.kwargs.get('label','')))
    assert expected in data and 'usual calendar' not in data and not a.exception
    if i==3: assert "30/100" in data and "Review recommended" in data and "contact details you already have" in data
    if i==2: assert "30/100" in data and "combination adds 15" in data and "Review recommended" in data
    if not i:
        assert 'Review recommended' in data and 'ML: Flagged' in data
        conn.side_effect=None
        conn.return_value={'models':[{'name':ai.MODEL}]}
    assert len(db.get_scans())==i+1
    print('Passed',expected)
 for text,expected in [('Send me the gift card numbers.', 'Gift card details requested'),('Never share your password.', 'No additional pattern matched'),('Never share your password. Forward your MFA code.', 'Credential or code requested')]:
    import joblib
    baseline=analyze_email('\n'+text)['risk_score']
    flag=joblib.load('phase13b_model.joblib').predict(['\n'+text])[0]
    decision='Review recommended' if baseline>=30 or flag else 'No flag'
    a=AppTest.from_file('phishlab_phase17.py',default_timeout=30).run()
    a.text_area[0].set_value(text)
    a.button[0].click().run()
    assert not a.exception
    data=next(c.kwargs['data'] for c in reversed(dl.call_args_list) if 'Security Report' in c.kwargs.get('label',''))
    assert expected in data and f'Rule Score: {baseline}/100' in data and f'Final Decision: {decision}' in data, data
    print('Passed',expected)
 a.text_input[0].set_value("Office supplies")
 a.text_input[1].set_value("manager@company.example")
 a.text_area[0].set_value("Send me the gift card numbers.")
 a.button[0].click().run()
 assert not a.exception and any('Gift card details requested' in w.value for w in a.warning)
 assert any('classifier flagged' in w.value for w in a.warning)
 assert any(m.value=='15/100' for m in a.metric)
 count=len(db.get_scans())
 next(b for b in a.button if b.label=='Clear').click().run()
 assert not a.exception and not a.text_area[0].value and len(db.get_scans())==count
 assert not any('Gift card details requested' in w.value for w in a.warning)
 print('Phase 17 checks passed')
