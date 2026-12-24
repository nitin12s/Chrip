# Chrip Messenger

Chrip is a responsive web messenger built with FastAPI and a progressive web app interface.

## Local Development

### Backend
```powershell
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```

Configure `JWT_SECRET` and `FRONTEND_ORIGINS` in `backend/.env`.
Never commit `.env` or reuse an exposed secret. Generate a strong random JWT secret.
For OTP email delivery, also configure `GMAIL_USER` and `GMAIL_APP_PASSWORD`.
Use a Gmail App Password, not the normal Gmail account password.

### Open the App
Open `http://127.0.0.1:8000/` when the backend is running. The backend also serves the web application.

## Deployment

Deploy the project on a platform that supports FastAPI, such as Render or Railway.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/nitin12s/Chrip)

Repository: https://github.com/nitin12s/Chrip

Render service name in this project: `chrip`

Expected Render URL:
```text
https://chrip.onrender.com
```

Set `FRONTEND_ORIGINS` to the exact live URL after deployment. For Vercel, this FastAPI
backend and SQLite storage require a separate serverless/Python-compatible setup plus a persistent
database; the current project is configured for Render rather than Vercel. Supabase is not
configured and is not required unless you migrate the SQLite database.

Start command:
```bash
uvicorn app:app --app-dir backend --host 0.0.0.0 --port $PORT
```

Set these environment variables on the hosting platform:

- `JWT_SECRET`
- `GMAIL_USER`
- `GMAIL_APP_PASSWORD`
- `FRONTEND_ORIGINS` as a comma-separated list of deployed frontend origins

Users can register and log in directly with email and password. Account details, password hashes,
and chat history are stored in the local SQLite database `backend/data/chrip.db`. Password changes are
available from the Profile menu.

The repository includes `render.yaml` for a one-click Render Web Service deployment.

## Android APK

After deployment over HTTPS, open the deployed Chrip URL in Chrome, then use **Install app** or **Add to Home screen**.

For a native APK, wrap the deployed HTTPS URL with Android Studio, Bubblewrap TWA, or another Android web-app wrapper. Use the PWA manifest and `/icon.svg` for app metadata.
