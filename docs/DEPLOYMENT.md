# Deployment Guide — Sentinel AI

## Local Execution (Windows PowerShell)

```powershell
py -3.12 -m pip install -r requirements.txt
py -3.12 -m streamlit run app.py
```

## Streamlit Community Cloud

1. Push the repository to GitHub (`.gitignore` excludes `data/` raw logs and large training/test CSVs while retaining `models/`, `outputs/` summaries, and `samples/`).
2. In Streamlit Community Cloud, create a new app:
   - **Python version:** `3.12`
   - **Main file path:** `app.py`
   - **Requirements file:** `requirements.txt`
3. Verify `.streamlit/config.toml` is included (`maxUploadSize = 20`, `enableXsrfProtection = true`).
4. Do not add private organizational logs or secrets to the public repository.
