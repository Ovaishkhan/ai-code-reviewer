# AI Autonomous Code Reviewer & Security Auditor

A web app that scans source code (Python, JavaScript/TypeScript, Java) for security
vulnerabilities, bugs and code-quality problems. It explains each issue with AI,
suggests fixed code, and produces a downloadable PDF audit report.

**Stack:** FastAPI (Python) · React (Vite) · SQLite locally / PostgreSQL when hosted ·
Bandit + custom pattern rules · any OpenAI-compatible LLM (Groq, Gemini, Ollama).

## Run it locally

Needs **Python 3.11+**. Node.js is only needed if you change the frontend.

1. Double-click **`start.bat`**. The first run creates `backend/.venv` and installs packages.
2. Open **http://localhost:8000**, register, create a project and upload code.
   Try the deliberately vulnerable files in [`samples/`](samples).

The API documentation is at http://localhost:8000/docs.

### Turn on the AI review (optional, free)

Without a key, scans still work and show rule-based fix advice.

1. Get a free key: Groq (https://console.groq.com/keys) or Google Gemini (https://aistudio.google.com/apikey).
2. Put it in `backend/.env` (created from `.env.example` on first run) as `LLM_API_KEY=...`.
   For Gemini, also change `LLM_BASE_URL` and `LLM_MODEL` to the commented Gemini values.
   Check that the provider still offers the model name: providers rename models often.
3. Restart `start.bat`. The dashboard shows "AI review on".

To make yourself an admin (admin panel: users and audit log), set `ADMIN_EMAIL` in
`backend/.env` **before** registering with that email.

## Development

```powershell
# backend tests
cd backend; .\.venv\Scripts\python.exe -m pytest -q

# frontend with hot reload (http://localhost:5173, API calls go to port 8000)
cd frontend; npm install; npm run dev

# rebuild the frontend that the backend serves
cd frontend; npm run build
```

## How a scan works

`backend/app/services/pipeline.py`
1. **Upload:** files or a .zip are saved. Unsafe zip paths, `node_modules` and oversized files are rejected. Code is never executed.
2. **Static analysis:** Bandit (Python), pattern rules (`rules.py`: SQL injection, XSS,
   command injection, eval, weak crypto, secrets, …) and duplicate-code detection.
3. **AI review:** for each file, the LLM explains each finding, writes fixed code and gives a
   confidence score. It also reports extra logic bugs. If the AI fails, rule-based advice is used.
4. **Report:** issues are rated Critical / High / Medium / Low, a risk score (0–100) is
   computed, and everything is saved for the history and the PDF.

## Project layout

```
backend/app/
  main.py            FastAPI app (also serves the built frontend)
  models.py          the 7 database tables
  routers/           auth, projects + upload, reports + PDF, admin
  services/          uploads, bandit_runner, rules, duplicates, llm, ai_review, pipeline, report_pdf
backend/tests/       pytest suite (synopsis test cases TC-01 to TC-10 and TC-12; TC-11, GitHub repos, isn't built yet)
frontend/src/        React pages: Login, Dashboard, Project, Report, Admin
samples/             intentionally vulnerable demo code
```
