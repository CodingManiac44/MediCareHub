# MediCare Hub

MediCare Hub is a small Practo-style clinic management MVP built with plain Python.
It uses Python's built-in web server and SQLite, so no extra package install is needed.

## Features

- Login-protected clinic dashboard
- Patient records
- Appointment booking
- Chamber, video, and phone consultation mode
- E-prescription creation
- Prescription history
- SQLite database storage

## Project Files

- `app.py` - main Python web app
- `clinic.db` - SQLite database, created automatically after first run
- `README.md` - run instructions

## How To Run

Open PowerShell in this project folder:

```powershell
cd C:\Users\Hp\Documents\Codex\2026-06-05\app-name-key-features-platform-notes
```

If Python is installed normally:

```powershell
python app.py
```

If `python` is not recognized, use the Codex bundled Python:

```powershell
& 'C:\Users\Hp\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' app.py
```

Then open this URL in your browser:

```text
http://127.0.0.1:8000/
```

## Demo Login

```text
Username: admin
Password: admin123
```

Change the default password before using this with real data.

## How To Stop

Go to the terminal where the app is running and press:

```text
Ctrl + C
```

## Notes

- The app creates `clinic.db` automatically.
- The default port is `8000`.
- If port `8000` is busy, edit this line in `app.py`:

```python
port = 8000
```

Change it to another port, for example:

```python
port = 8080
```
