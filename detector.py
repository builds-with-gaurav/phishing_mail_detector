import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB

data = pd.read_csv("sample_mails.csv")

X = data["email"]
y = data["label"]

vectorizer = TfidfVectorizer()
X_vec = vectorizer.fit_transform(X)

model = MultinomialNB()
model.fit(X_vec, y)

def detect_phishing(email_text):
    email_vec = vectorizer.transform([email_text])
    prediction = model.predict(email_vec)[0]

    if prediction == "phishing":
        return "⚠️ PHISHING EMAIL DETECTED"
    else:
        return "✅ LEGITIMATE EMAIL"