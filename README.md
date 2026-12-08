# NETPLAY TV BR — Guia do Revendedor

Site para revendedores NETPLAY TV BR, pronto para hospedar no Railway.

## Rodar local
```bash
pip install -r requirements.txt
python app.py
```

## Railway
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT` (já no Procfile)
- A porta vem da variável `PORT` do Railway.
