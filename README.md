# WebDefender

Small Flask app I built to learn how input sanitizing works against XSS. It
takes user input, runs it through escaping / bleach, and echoes the safe version
back. Learning project, not a library to drop into prod.

## Run

```bash
pip install flask bleach
python main.py
```

Serves on http://0.0.0.0:8080.

## License

MIT
