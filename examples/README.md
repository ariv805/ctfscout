# Example workflow

This directory is intentionally kept small. Use a local challenge file and run:

```powershell
python ..\ctfscout.py challenge.txt --mode triage --no-run
python ..\ctfscout.py challenge.txt --mode crypto:affine --no-run
```

Do not commit real challenge files, flags, credentials, or network captures. The repository `.gitignore` excludes common artifact and report formats.
