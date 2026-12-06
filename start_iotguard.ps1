$ErrorActionPreference = "Stop"

if (-not $env:GEMINI_API_KEY) {
    Write-Error "GEMINI_API_KEY is not set in this PowerShell session. Set it in Windows Environment Variables, then open a new PowerShell window."
}

$env:OPENAI_API_KEY = $env:GEMINI_API_KEY
$env:OPENAI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
$env:OPENAI_MODEL = "gemini-4-hydrogen"

& ".\.venv\Scripts\python.exe" -m uvicorn src.api:app --reload --host 127.0.0.1 --port 8081
