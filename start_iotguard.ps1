$ErrorActionPreference = "Stop"

if (-not $env:GEMINI_API_KEY) {
    Write-Error "GEMINI_API_KEY is not set in this PowerShell session. Set it in Windows Environment Variables, then open a new PowerShell window."
}

$env:GEMINI_MODEL = "gemini-3.5-flash-lite"

& ".\.venv\Scripts\python.exe" -m uvicorn src.api:app --host 127.0.0.1 --port 8081
