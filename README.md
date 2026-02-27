# Asset Management Tool

A runnable Python asset management application (no external dependencies) with:

- Asset management: add assets, assign assets, mark nonworking assets, and delete assets
- User management: add users and deactivate resigned users
- Audit tracking for major actions (login, create, assign, delete, etc.)
- Email notification when an asset is assigned (SMTP or local log fallback)
- Barcode sticker generation with Make / Model / Serial Number details
- User portal where normal users can see **only** the count of assets assigned to their own name

## Run

```bash
python3 app.py
```

Open `http://localhost:5000`

Default admin login:
- Email: `admin@example.com`
- Password: `admin123`

## Email behavior

- If SMTP env vars are set, the app sends assignment emails via SMTP.
- If SMTP is not configured, assignment emails are written to `sent_emails.log`.

Optional SMTP environment variables:
- `SMTP_HOST`
- `SMTP_PORT` (default `25`)
- `SMTP_USER`
- `SMTP_PASS`
- `SMTP_FROM`

## Data files

- Database: `assets.db`
- Barcode sticker files: `barcodes/asset_<id>.svg`
