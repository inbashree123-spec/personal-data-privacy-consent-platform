# PrivacyGuard + SHOPEASE

PrivacyGuard is a privacy data concern management system built as a B2B security layer for startup platforms.
This project also includes a linked royal shopping website called `SHOPEASE`.

## Features

- PrivacyGuard landing page and login
- User dashboard with permission controls, tracker history, notifications, and email records
- PrivacyGuard admin dashboard for customer monitoring
- SHOPEASE user dashboard with products, cart, and grant/revoke access flow
- SHOPEASE admin dashboard with:
  - `Track address`
  - `Use camera access`
  - `Use mic access`
- Hourly threshold alerts for SHOPEASE admin retrieval actions
- MongoDB backend
- Gmail SMTP email support
### Demo Access

The application includes separate user and administrator roles for demonstration purposes.
Demo credentials are intentionally not published in this repository.`
    `

## Local Run

1. Install dependencies:
   `pip install -r requirements.txt`
2. Make sure MongoDB is running locally, or set `MONGO_URI` to a remote MongoDB Atlas cluster.
3. Start the app:
   `python app.py`
4. Open:
   `http://127.0.0.1:5000`
5. SHOPEASE is available at:
   `http://127.0.0.1:5000/shopease`

## Environment Variables

Copy values from `.env.example` when needed:

- `SECRET_KEY`
- `MONGO_URI`
- `MONGO_DB_NAME`
- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USE_TLS`
- `SMTP_USER`
- `SMTP_PASSWORD`
- `SMTP_FROM`

## Deploy On Render

This repo is prepared for Render deployment.

Files added for deployment:

- `render.yaml`
- `.env.example`
- `gunicorn` in `requirements.txt`

### Steps

1. Push this project to GitHub.
2. Create a MongoDB Atlas database and copy its connection string.
3. Create a Render account.
4. In Render, create a new Blueprint or Web Service from your GitHub repo.
5. If using the included blueprint, Render will read `render.yaml`.
6. Set these environment variables in Render:
   - `MONGO_URI`
   - `MONGO_DB_NAME`
   - `SMTP_USER`
   - `SMTP_PASSWORD`
   - `SMTP_FROM`
7. Deploy the service.
8. Open the generated Render URL.

### Render Start Command

If you create the service manually instead of using `render.yaml`, use:

- Build command:
  `pip install -r requirements.txt`
- Start command:
  `gunicorn app:app`

## MongoDB Atlas Notes

- Use a MongoDB Atlas connection string in `MONGO_URI`
- Make sure your Atlas network access allows connections from Render
- Make sure the Atlas database user has read/write access

## Email Notes

- For Gmail SMTP, use a Google App Password
- `SMTP_USER` and `SMTP_FROM` can be the same Gmail address
- The notification recipient is the user email stored in the dashboard

## Threshold Notes

- User product grant/revoke actions do not trigger threshold alerts
- Only SHOPEASE admin retrieval actions trigger the admin threshold
- Threshold rule:
  every `7` tracked uses within `1 hour` creates a notification and an email
