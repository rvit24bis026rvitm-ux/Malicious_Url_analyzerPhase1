# CyberSec AI — Groq Edition

This package preserves the original CyberSec AI frontend, URL scanner, ECHO scan assistant, general chat, login/register, and SQLite history. The AI provider is Groq.

## Windows setup (PowerShell)

1. Extract the ZIP. Open the **ai** folder in VS Code (the folder containing `main.py` and `requirements.txt`).
2. Open `.env` and replace `PASTE_YOUR_GROQ_API_KEY_HERE` with your Groq API key. Keep the model set to `qwen/qwen3.8-27b` (it was present in the model list returned by your account).
3. In the VS Code terminal, run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

4. Open the exact URL printed in the terminal. Usually it is `http://127.0.0.1:8000`. If port 8000 is already occupied, the app automatically uses 8001, 8002, etc.
5. Stop the server with `Ctrl+C`.

## Notes

- The API key is intentionally not included in this ZIP. Use your own key in `.env`.
- The app and local URL scanner can start without an API key; AI chat/ECHO will show a clear configuration error until a key is added.
- Do not upload `.env` or share your API key.
- Existing `cybersec.db` data from the supplied project is retained. Back it up before making major changes.
