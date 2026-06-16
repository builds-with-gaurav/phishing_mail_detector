"""
╔══════════════════════════════════════════════════════════════╗
║       HYBRID PHISHING DETECTOR — ML + LLM Combined         ║
║       Step 1: ML (TF-IDF + Naive Bayes) — Fast check       ║
║       Step 2: LLM (Groq AI) — Deep analysis                ║
║       Step 3: Combined verdict — Maximum accuracy          ║
╚══════════════════════════════════════════════════════════════╝
"""

import re
import os
import json
import datetime
import email
from email import policy
from html.parser import HTMLParser
from dotenv import load_dotenv

load_dotenv()

# ══════════════════════════════════════════════════════════════
#  SECTION 1: HTML CLEANING
# ══════════════════════════════════════════════════════════════

class HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text_parts   = []
        self.skip_tags    = {'style', 'script', 'head', 'meta', 'link', 'noscript'}
        self._skip_active = False

    def handle_starttag(self, tag, attrs):
        if tag.lower() in self.skip_tags:
            self._skip_active = True
        if tag.lower() in ('p','br','div','tr','li','h1','h2','h3'):
            self.text_parts.append('\n')

    def handle_endtag(self, tag):
        if tag.lower() in self.skip_tags:
            self._skip_active = False

    def handle_data(self, data):
        if not self._skip_active:
            c = data.strip()
            if c:
                self.text_parts.append(c)

    def get_text(self):
        return ' '.join(self.text_parts)


def strip_html(html: str) -> str:
    ext = HTMLTextExtractor()
    try:
        ext.feed(html)
        text = ext.get_text()
    except Exception:
        text = re.sub(r'<[^>]+>', ' ', html)
    text = re.sub(r'=[0-9A-Fa-f]{2}', '', text)
    text = re.sub(r'[ \t]+', ' ', text)
    text = re.sub(r'\n{3,}', '\n\n', text)
    return text.strip()


def is_html(text: str) -> bool:
    return any(i.lower() in text.lower() for i in
               ['<html','<body','<div','<td','font-family','style=3D','<!DOCTYPE','<p>'])


def clean_input(text: str) -> str:
    if is_html(text):
        print("⚠️  HTML detected — auto-cleaning...")
        text = strip_html(text)
        print("✅ Cleaned.\n")
    return text.strip()


# ══════════════════════════════════════════════════════════════
#  SECTION 2: ML DATASET (60 emails)
# ══════════════════════════════════════════════════════════════

DATASET = [
    # PHISHING (30)
    ("Your bank account has been suspended. Verify immediately at http://bank-secure-login.xyz or lose access permanently. Enter your SSN and password.", "phishing"),
    ("CONGRATULATIONS! You won $1,000,000 in Microsoft Lottery. Send your bank details and $250 processing fee to claim your prize.", "phishing"),
    ("URGENT: Your PayPal account is limited. Click http://paypal-verify.ru/login to restore access within 24 hours or funds will be frozen.", "phishing"),
    ("Dear employee, your password expires TODAY. Reset at http://company-portal.login-reset.com immediately or VPN access will be revoked.", "phishing"),
    ("Amazon order $847.99 placed. If you did NOT order, cancel NOW at http://amazon-orders.refund-cancel.com within 1 HOUR.", "phishing"),
    ("Your iCloud storage is full. Your photos will be DELETED in 24 hours. Verify Apple ID at http://apple-id-verify.com now.", "phishing"),
    ("I am Barrister James from Nigeria. My client died leaving $15.5 million. You share his surname. Send bank details for 40% share.", "phishing"),
    ("Netflix billing alert. Your payment failed. Update credit card at http://netflix-billing.update-card.xyz or account suspended.", "phishing"),
    ("IRS FINAL WARNING: Tax evasion case filed against you. Pay $4,823 via iTunes gift cards immediately to avoid arrest.", "phishing"),
    ("Your DHL package could not be delivered. Pay $2.99 customs fee at http://dhl-redelivery.customs-fee.com or package returned.", "phishing"),
    ("URGENT: Someone accessed your Google account from Russia. Verify identity at http://google-security.verify-now.net immediately.", "phishing"),
    ("COVID relief payment of $1,400 available. Claim at http://irs-relief.gov-benefits.xyz Enter SSN and bank routing number.", "phishing"),
    ("Your WhatsApp account will be banned. Verify at http://whatsapp-verify.account-confirm.com within 12 hours to keep access.", "phishing"),
    ("HR Department: Update direct deposit banking details by Friday at http://company-hr.direct-deposit.xyz or payroll will be held.", "phishing"),
    ("Your credit card was charged $523. If unauthorized, dispute at http://visa-dispute.secure-claims.com within 24 hours.", "phishing"),
    ("Win a free iPhone 15! You are selected. Click http://free-iphone-winner.com and enter credit card for shipping only $1.99.", "phishing"),
    ("Your email storage is 99% full. Upgrade now at http://email-storage.upgrade-account.xyz or emails will stop delivering.", "phishing"),
    ("FINAL NOTICE: Your electricity will be disconnected in 2 hours. Pay outstanding $234 at http://electric-pay.urgent-bill.com", "phishing"),
    ("Suspicious login detected on your Amazon account from China. Verify at http://amazon-security.account-verify.ru immediately.", "phishing"),
    ("Your Instagram account will be deleted for violating terms. Appeal at http://instagram-appeal.account-restore.com within 24 hours.", "phishing"),
    ("Bank transfer of $3,200 initiated. If not you, cancel at http://bank-transfer.cancel-now.xyz Enter account number and PIN.", "phishing"),
    ("You have unclaimed tax refund of $2,847. Claim at http://tax-refund.irs-claims.xyz Submit SSN and bank account number.", "phishing"),
    ("Your Dropbox files will be permanently deleted. Reactivate at http://dropbox-reactivate.storage-restore.com now.", "phishing"),
    ("LinkedIn: Your profile has been restricted. Unlock at http://linkedin-unlock.account-verify.net Enter email and password.", "phishing"),
    ("Dear winner, your email won our annual draw. Send name, address and $150 release fee to collect $500,000 prize.", "phishing"),
    ("Your Spotify payment failed. Update at http://spotify-billing.payment-update.xyz or music stops today.", "phishing"),
    ("MICROSOFT SUPPORT: Virus detected on your computer. Call 1-800-FAKE-HELP immediately or all data will be destroyed.", "phishing"),
    ("Your passport verification required. Upload documents at http://passport-verify.gov-documents.xyz within 48 hours.", "phishing"),
    ("Work from home earn $500 per day no experience needed. Apply now http://easy-money-jobs.com enter bank details.", "phishing"),
    ("Your Uber account shows suspicious activity. Verify at http://uber-account.verify-secure.xyz or account suspended.", "phishing"),
    # LEGITIMATE (30)
    ("Your GitHub pull request #142 was merged into main by john.doe. View at https://github.com/company/repo/pull/142", "legitimate"),
    ("Your Amazon order #123-456 has shipped. Estimated delivery December 14. Track at https://www.amazon.com/orders", "legitimate"),
    ("Weekly learning summary: Machine Learning Week 3 completed. You are on a 5-day streak! View at https://www.coursera.org", "legitimate"),
    ("Google Cloud invoice for November ready. Amount Rs 847. Due December 15. View at https://console.cloud.google.com/billing", "legitimate"),
    ("Reminder: Team standup in 15 minutes. Join Google Meet at https://meet.google.com/abc-defg-hij", "legitimate"),
    ("Your Stack Overflow answer was accepted. You earned 15 reputation points. Total 1247. View at https://stackoverflow.com", "legitimate"),
    ("LeetCode daily challenge ready. Problem: Maximum Subarray. Your streak 7 days. Solve at https://leetcode.com/problems/daily", "legitimate"),
    ("Your Zoom meeting recording available. Meeting: ML Project Discussion. Duration 1 hour. View at https://zoom.us/rec", "legitimate"),
    ("Congratulations! You earned Python Skills Certificate. Score 92 out of 100. Download at https://www.hackerrank.com", "legitimate"),
    ("Your Anthropic API usage November: 2.8 million tokens. Estimated cost $14.24. View at https://console.anthropic.com", "legitimate"),
    ("New comment on your blog post. User john123 commented: Great explanation of neural networks!", "legitimate"),
    ("Your flight booking confirmed. PNR ABC123. Delhi to Mumbai December 15 6:30 AM. Check in at https://www.airindia.com", "legitimate"),
    ("Meeting notes from today standup shared. View the document at https://docs.google.com/document/abc123", "legitimate"),
    ("Your npm package published successfully. Package my-react-library version 1.2.0 is live on npmjs.com", "legitimate"),
    ("Coursera assignment graded. Introduction to ML Week 4 quiz score 89 out of 100. Keep it up!", "legitimate"),
    ("Your password was changed successfully. If you did not make this change contact support at https://support.google.com", "legitimate"),
    ("New follower on GitHub. developer_xyz started following you. View profile at https://github.com/developer_xyz", "legitimate"),
    ("Your Razorpay payment of Rs 2999 was successful. Order ID order_ABC123. Receipt at https://dashboard.razorpay.com", "legitimate"),
    ("Jenkins build successful. Branch main. Build 142 all 47 tests passed. Duration 3 minutes 22 seconds.", "legitimate"),
    ("Your internshala application was viewed by TechCorp. They are interested in your profile. Check at internshala.com", "legitimate"),
    ("Google Calendar: Project deadline tomorrow at 5 PM. Event Submit ML assignment. Location Online submission portal.", "legitimate"),
    ("Slack message from team lead: Hey can you review the PR I just raised? Link in the thread.", "legitimate"),
    ("Your Vercel deployment is live. Project my-portfolio. URL https://my-portfolio.vercel.app Build time 45 seconds.", "legitimate"),
    ("Newsletter: This week in AI. Topics GPT-5 release new diffusion models reinforcement learning breakthrough.", "legitimate"),
    ("Your library book due in 3 days. Book Clean Code by Robert Martin. Renew at https://library.university.edu", "legitimate"),
    ("Figma file shared with you. Design_v2.fig shared by priya.sharma@company.com. View at https://figma.com/file/abc", "legitimate"),
    ("Your electric bill for November Rs 1247. Due date December 10. Pay at https://www.bescom.co.in", "legitimate"),
    ("Code review requested. Senior dev requested changes on your PR. View comments at https://github.com/repo/pull/89", "legitimate"),
    ("Your Udemy course certificate ready. Course Complete Python Bootcamp. Download at https://www.udemy.com/certificate", "legitimate"),
    ("Hackathon registration confirmed. Agents League Hackathon. Date June 14. Access portal at https://devpost.com/hackathon", "legitimate"),
]


# ══════════════════════════════════════════════════════════════
#  SECTION 3: ML MODEL
# ══════════════════════════════════════════════════════════════

def train_ml_model():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.pipeline import Pipeline

    texts  = [d[0] for d in DATASET]
    labels = [d[1] for d in DATASET]

    model = Pipeline([
        ('tfidf', TfidfVectorizer(ngram_range=(1,2), max_features=5000, stop_words='english')),
        ('clf',   MultinomialNB(alpha=0.1))
    ])
    model.fit(texts, labels)
    return model


def ml_predict(model, text: str) -> dict:
    import numpy as np
    proba      = model.predict_proba([text])[0]
    classes    = list(model.classes_)
    prediction = classes[np.argmax(proba)]
    phi_prob   = int(proba[classes.index('phishing')]  * 100)
    leg_prob   = int(proba[classes.index('legitimate')] * 100)

    # Top features
    vectorizer    = model.named_steps['tfidf']
    tfidf_matrix  = vectorizer.transform([text])
    feature_names = vectorizer.get_feature_names_out()
    scores        = tfidf_matrix.toarray()[0]
    top_idx       = scores.argsort()[-6:][::-1]
    top_words     = [feature_names[i] for i in top_idx if scores[i] > 0]

    return {
        'classification': 'PHISHING' if prediction == 'phishing' else 'LEGITIMATE',
        'phishing_prob':  phi_prob,
        'legit_prob':     leg_prob,
        'confidence':     int(max(proba) * 100),
        'risk_score':     round(phi_prob / 10),
        'top_words':      top_words,
    }


# ══════════════════════════════════════════════════════════════
#  SECTION 4: LLM MODEL (GROQ)
# ══════════════════════════════════════════════════════════════

TRUSTED_DOMAINS = [
    "gmail.com","google.com","microsoft.com","outlook.com","amazon.com",
    "github.com","linkedin.com","anthropic.com","leetcode.com","hackerrank.com",
    "coursera.org","zoom.us","stackoverflow.com","apple.com","netflix.com",
    "paypal.com","slack.com","discord.com","devpost.com","unstop.com",
    "hackerearth.com","internshala.com","groq.com","vercel.com","youtube.com",
]


def llm_predict(email_data: dict) -> dict:
    from groq import Groq

    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise ValueError("GROQ_API_KEY not found in .env file!")

    client = Groq(api_key=api_key)

    email_text = f"""Subject : {email_data.get('subject','Unknown')}
From    : {email_data.get('sender', 'Unknown')}
Body    : {email_data.get('body','')[:3000]}"""

    trusted_hint = ""
    for domain in TRUSTED_DOMAINS:
        if domain.lower() in email_data.get('sender','').lower():
            trusted_hint = f"\nNOTE: '{domain}' is a known legitimate service."
            break

    prompt = f"""You are a cybersecurity expert. Analyze this email for phishing.

RULES:
- Known companies (Google, Microsoft, GitHub, Amazon) sending automated emails = NOT phishing
- Real phishing: wrong domains, asking passwords/SSN/credit card on unknown sites, fake prizes
{trusted_hint}

EMAIL:
{email_text}

Return ONLY valid JSON:
{{
  "classification": "PHISHING" or "SUSPICIOUS" or "LEGITIMATE",
  "confidence": <0-100>,
  "risk_score": <0-10>,
  "reasons": ["reason 1", "reason 2", "reason 3"],
  "red_flags": ["flag 1", "flag 2"],
  "verdict_explanation": "2-3 sentence explanation",
  "what_to_do": "one clear action"
}}"""

    response = client.chat.completions.create(
        model       = "llama-3.3-70b-versatile",
        messages    = [{"role": "user", "content": prompt}],
        temperature = 0.1,
        max_tokens  = 700,
    )
    raw = response.choices[0].message.content.strip()
    raw = re.sub(r'^```(?:json)?\s*', '', raw)
    raw = re.sub(r'\s*```$', '', raw)
    return json.loads(raw)


# ══════════════════════════════════════════════════════════════
#  SECTION 5: COMBINE RESULTS
# ══════════════════════════════════════════════════════════════

def combine_results(ml: dict, llm: dict) -> dict:
    """
    Combine ML + LLM results into one final verdict.

    Logic:
    - Both say PHISHING   → PHISHING (high confidence)
    - Both say LEGITIMATE → LEGITIMATE (high confidence)
    - One says PHISHING, other LEGITIMATE → SUSPICIOUS
    - LLM says SUSPICIOUS → SUSPICIOUS
    - Average the risk scores
    """
    ml_class  = ml['classification']   # PHISHING or LEGITIMATE
    llm_class = llm['classification']  # PHISHING, SUSPICIOUS, LEGITIMATE

    # Determine final classification
    if ml_class == 'PHISHING' and llm_class == 'PHISHING':
        final = 'PHISHING'
        agreement = '🔴 Both ML and LLM agree: PHISHING'
    elif ml_class == 'LEGITIMATE' and llm_class == 'LEGITIMATE':
        final = 'LEGITIMATE'
        agreement = '🟢 Both ML and LLM agree: LEGITIMATE'
    elif llm_class == 'SUSPICIOUS':
        final = 'SUSPICIOUS'
        agreement = '🟡 LLM flagged as SUSPICIOUS — caution advised'
    elif ml_class == 'PHISHING' and llm_class == 'LEGITIMATE':
        final = 'SUSPICIOUS'
        agreement = '🟡 ML says PHISHING, LLM says LEGITIMATE — needs caution'
    elif ml_class == 'LEGITIMATE' and llm_class == 'PHISHING':
        final = 'PHISHING'
        agreement = '🔴 LLM detected PHISHING (ML missed it — LLM wins)'
    else:
        final = 'SUSPICIOUS'
        agreement = '🟡 Mixed signals — treat with caution'

    # Average risk score (LLM weighted more — 60/40)
    avg_risk = round(ml['risk_score'] * 0.4 + llm['risk_score'] * 0.6)

    # Average confidence
    avg_conf = round(ml['confidence'] * 0.4 + llm['confidence'] * 0.6)

    return {
        'final_classification': final,
        'agreement':            agreement,
        'avg_risk_score':       avg_risk,
        'avg_confidence':       avg_conf,
        'ml_result':            ml,
        'llm_result':           llm,
    }


# ══════════════════════════════════════════════════════════════
#  SECTION 6: INPUT
# ══════════════════════════════════════════════════════════════

def print_banner():
    print("\n" + "═"*60)
    print("   🛡️  HYBRID PHISHING DETECTOR")
    print("   ML (Naive Bayes) + LLM (Groq AI) Combined")
    print("═"*60)


def get_email_from_user() -> dict:
    print("\n📥 How do you want to input the email?")
    print("   [1] Paste email text directly")
    print("   [2] Load from a .txt file")
    print("   [3] Load from a .eml file")
    print("   [4] Exit")

    choice = input("\nEnter choice (1/2/3/4): ").strip()

    if choice == '1':
        print("\n📋 Paste email below. Press ENTER TWICE when done.\n")
        lines, empty = [], 0
        while empty < 2:
            line = input()
            if line == '': empty += 1
            else:
                empty = 0
                lines.append(line)
        raw = '\n'.join(lines).strip()
        if not raw:
            print("❌ Empty input.")
            return {}
        raw = clean_input(raw)
        subject, sender = 'Pasted Email', 'Unknown'
        sm = re.search(r'Subject[:\s]+(.+)', raw, re.IGNORECASE)
        fm = re.search(r'From[:\s]+(.+)',    raw, re.IGNORECASE)
        if sm: subject = sm.group(1).strip()[:100]
        if fm: sender  = fm.group(1).strip()[:100]
        return {'subject': subject, 'sender': sender,
                'date': str(datetime.date.today()), 'body': raw}

    elif choice == '2':
        path = input("\nEnter path to .txt file: ").strip().strip('"').strip("'")
        if not os.path.exists(path):
            print(f"❌ Not found: {path}"); return {}
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()
        content = clean_input(content)
        subject = os.path.basename(path).replace('.txt','')
        sender  = 'Unknown'
        sm = re.search(r'Subject[:\s]+(.+)', content, re.IGNORECASE)
        fm = re.search(r'From[:\s]+(.+)',    content, re.IGNORECASE)
        if sm: subject = sm.group(1).strip()[:100]
        if fm: sender  = fm.group(1).strip()[:100]
        print(f"✅ Loaded: {subject}")
        return {'subject': subject, 'sender': sender,
                'date': str(datetime.date.today()), 'body': content}

    elif choice == '3':
        dirs = [os.path.join(os.path.expanduser("~"), d) for d in ["Downloads","Desktop"]]
        emls = []
        for folder in dirs:
            if os.path.exists(folder):
                for f in sorted(os.listdir(folder),
                                key=lambda x: os.path.getmtime(os.path.join(folder,x)),
                                reverse=True):
                    if f.lower().endswith('.eml'):
                        emls.append(os.path.join(folder, f))
        if emls:
            print("\n📧 .eml files found:\n")
            for i, fp in enumerate(emls, 1):
                print(f"   [{i}] {os.path.basename(fp)}")
            sel = input("\nEnter number: ").strip()
            if sel.isdigit() and 1 <= int(sel) <= len(emls):
                path = emls[int(sel)-1]
            else:
                print("❌ Invalid."); return {}
        else:
            path = input("Enter full .eml path: ").strip().strip('"').strip("'")

        if not os.path.exists(path):
            print(f"❌ Not found: {path}"); return {}

        print(f"📧 Parsing: {os.path.basename(path)}")
        with open(path, 'rb') as f:
            msg = email.message_from_bytes(f.read(), policy=policy.default)

        subject = msg.get('subject','No Subject')
        sender  = msg.get('from','Unknown')
        date    = msg.get('date', str(datetime.date.today()))
        body    = ''

        if msg.is_multipart():
            for part in msg.walk():
                ctype   = part.get_content_type()
                charset = part.get_content_charset() or 'utf-8'
                if ctype == 'text/plain':
                    try:
                        body = part.get_payload(decode=True).decode(charset, errors='replace')
                        break
                    except: pass
                elif ctype == 'text/html' and not body:
                    try:
                        body = strip_html(part.get_payload(decode=True).decode(charset, errors='replace'))
                    except: pass
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or 'utf-8'
                raw = payload.decode(charset, errors='replace')
                body = strip_html(raw) if is_html(raw) else raw

        print(f"✅ Parsed: {subject}")
        return {'subject': subject, 'sender': sender, 'date': date, 'body': body.strip()}

    elif choice == '4':
        return {'exit': True}
    else:
        print("❌ Invalid choice."); return {}


# ══════════════════════════════════════════════════════════════
#  SECTION 7: DISPLAY COMBINED RESULT
# ══════════════════════════════════════════════════════════════

def display_combined(combined: dict, email_data: dict):
    final = combined['final_classification']
    risk  = combined['avg_risk_score']
    ml    = combined['ml_result']
    llm   = combined['llm_result']

    if final == 'PHISHING':
        icon, label, color = '🚨', 'PHISHING', 'DELETE this email. Do NOT click any link.'
    elif final == 'SUSPICIOUS':
        icon, label, color = '⚠️ ', 'SUSPICIOUS', 'Be careful. Verify sender before clicking anything.'
    else:
        icon, label, color = '✅', 'LEGITIMATE', 'This email looks safe.'

    print("\n" + "═"*60)
    print(f"   {icon}  RESULT: {label}")
    print("═"*60)

    # Risk meter — simple visual
    risk_bar = '█' * risk + '░' * (10 - risk)
    print(f"\n   Risk Level  :  [{risk_bar}]  {risk}/10")
    print(f"   What to do  :  {color}")

    # One line from each model
    print(f"\n   🤖 ML says  :  {ml['classification']}  ({ml['confidence']}% sure)")
    llm_cls = llm['classification']
    print(f"   🧠 AI says  :  {llm_cls}  ({llm['confidence']}% sure)")

    # Why
    print(f"\n   Why?")
    for r in llm.get('reasons', [])[:3]:
        print(f"   → {r}")

    # Red flags only if present
    flags = [f for f in llm.get('red_flags', []) if f]
    if flags and final != 'LEGITIMATE':
        print(f"\n   Red Flags:")
        for f in flags[:3]:
            print(f"   ⛳ {f}")

    print("═"*60 + "\n")


# ══════════════════════════════════════════════════════════════
#  SECTION 8: SAVE LOG
# ══════════════════════════════════════════════════════════════

def save_log(email_data: dict, combined: dict, log_file="hybrid_detection_log.txt"):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(f"\n{'='*60}\n")
        f.write(f"Timestamp       : {ts}\n")
        f.write(f"Subject         : {email_data.get('subject','N/A')}\n")
        f.write(f"From            : {email_data.get('sender', 'N/A')}\n")
        f.write(f"Final Verdict   : {combined['final_classification']}\n")
        f.write(f"Agreement       : {combined['agreement']}\n")
        f.write(f"Avg Risk Score  : {combined['avg_risk_score']}/10\n")
        f.write(f"Avg Confidence  : {combined['avg_confidence']}%\n")
        f.write(f"ML Result       : {combined['ml_result']['classification']} ({combined['ml_result']['confidence']}%)\n")
        f.write(f"LLM Result      : {combined['llm_result']['classification']} ({combined['llm_result']['confidence']}%)\n")
        for r in combined['llm_result'].get('reasons',   []): f.write(f"  Reason  : {r}\n")
        for fl in combined['llm_result'].get('red_flags',[]): f.write(f"  RedFlag : {fl}\n")
    print(f"💾 Saved to: {log_file}")


# ══════════════════════════════════════════════════════════════
#  SECTION 9: MAIN
# ══════════════════════════════════════════════════════════════

def main():
    print_banner()

    # Check dependencies
    try:
        import sklearn
    except ImportError:
        print("❌ scikit-learn not installed! Run: py -m pip install scikit-learn")
        return

    if not os.getenv("GROQ_API_KEY"):
        print("\n⚠️  GROQ_API_KEY not found in .env!")
        print("   Add: GROQ_API_KEY=gsk_xxxxxxxxxx")
        print("   Get free key: console.groq.com\n")

    # Train ML model once at startup
    print("\n🔧 Training ML model on 60 sample emails...")
    ml_model = train_ml_model()
    print("✅ ML model ready!\n")

    session_count = 0

    while True:
        email_data = get_email_from_user()

        if email_data.get('exit'):
            print(f"\n👋 Goodbye! Analyzed {session_count} email(s). Stay safe! 🛡️\n")
            break

        if not email_data:
            if input("Try again? (y/n): ").strip().lower() != 'y': break
            continue

        body = email_data.get('body','')
        if not body:
            print("❌ Empty email."); continue

        preview = body[:200].replace('\n',' ')
        print(f"\n📄 Preview: \"{preview}...\"")
        print("─"*60)

        # Step 1: ML
        print("   🤖 Step 1/2 — ML Model analyzing...")
        ml_result = ml_predict(ml_model, body)
        print(f"   ML says: {ml_result['classification']} ({ml_result['confidence']}% confident)")

        # Step 2: LLM
        print("   🧠 Step 2/2 — LLM (Groq AI) analyzing...")
        try:
            llm_result = llm_predict(email_data)
            print(f"   LLM says: {llm_result['classification']} ({llm_result['confidence']}% confident)")

            # Step 3: Combine
            combined = combine_results(ml_result, llm_result)
            session_count += 1
            display_combined(combined, email_data)



        except ValueError as e:
            print(f"\n❌ {e}")
            print("   Showing ML result only:\n")
            ml_icon = '🚨' if ml_result['classification'] == 'PHISHING' else '✅'
            print(f"   {ml_icon} ML Result: {ml_result['classification']} | Risk: {ml_result['risk_score']}/10")
        except Exception as e:
            print(f"\n❌ LLM Error: {e}")

        print("─"*60)
        if input("🔄 Analyze another? (y/n): ").strip().lower() != 'y':
            print(f"\n👋 Goodbye! Analyzed {session_count} email(s). Stay safe! 🛡️\n")
            break


if __name__ == "__main__":
    main()