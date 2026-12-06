🔗 **Live demo:** https://YOUR-APP-LINK.streamlit.app

**How to use:** Paste any suspicious SMS, email, job offer or call transcript into the box and click Analyze. You get a risk score, scam type, warning signs and next steps. Please don't enter real passwords or OTPs.
# ScamShield AI
Experimental hackathon prototype for scam screening. Uses lexical rules and a logistic regression model trained on a tiny synthetic dataset; optional Gemini explanations. No live website reputation checks. Not a validated fraud detector.

## Run locally
`pip install -r requirements.txt`

`streamlit run app.py`

## Deploy
Push these files to a public GitHub repository. At https://share.streamlit.io/ create an app using that repository and app.py. Optionally set GEMINI_API_KEY in Streamlit secrets. Never commit API keys. Gemini sends user-entered content to Google only when opted in.

## Demo
Select a sample, click Analyze risk, inspect evidence and download the report. Test a benign message too. English rules only; optional Gemini may support other languages. Screenshot OCR is not implemented.
