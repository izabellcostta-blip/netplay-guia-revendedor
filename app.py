import os, json, urllib.request, urllib.parse
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "NETPLAY-TV-Guia-Revendedor/1.0"})
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/health")
def health():
    return {"ok": True, "app": "NETPLAY TV BR - Guia do Revendedor"}

@app.route("/api/buscar")
def buscar():
    """Busca capas de filmes/séries (Cinemeta + TVMaze) para o gerador de banner."""
    tipo = (request.args.get("tipo") or "filme").lower()
    q = (request.args.get("q") or "").strip()
    if len(q) < 2:
        return jsonify({"resultados": []})
    kind = "series" if tipo in ("serie", "série", "series", "tv", "novela", "novelas") else "movie"
    resultados = []
    try:
        url = f"https://v3-cinemeta.strem.io/catalog/{kind}/top/search={urllib.parse.quote(q)}.json"
        data = fetch_json(url)
        for m in (data.get("metas") or [])[:12]:
            resultados.append({
                "titulo": m.get("name") or "",
                "ano": m.get("releaseInfo") or "",
                "capa": m.get("poster") or "",
                "fundo": m.get("background") or "",
                "imdb_id": m.get("imdb_id") or m.get("id") or "",
                "tipo": kind,
                "sinopse": "",
            })
    except Exception:
        pass
    if kind == "series":
        try:
            data = fetch_json("https://api.tvmaze.com/search/shows?q=" + urllib.parse.quote(q))
            for item in data[:12]:
                s = item.get("show") or {}
                img = (s.get("image") or {}).get("original") or (s.get("image") or {}).get("medium") or ""
                resultados.append({
                    "titulo": s.get("name") or "",
                    "ano": (s.get("premiered") or "")[:4],
                    "capa": img, "fundo": img, "imdb_id": "",
                    "tipo": "series",
                    "sinopse": (s.get("summary") or "").replace("<p>", "").replace("</p>", "").replace("<b>", "").replace("</b>", ""),
                })
        except Exception:
            pass
    return jsonify({"resultados": resultados})

@app.route("/api/detalhes")
def detalhes():
    kind = "series" if (request.args.get("tipo") or "") in ("serie", "série", "series") else "movie"
    imdb_id = (request.args.get("id") or "").strip()
    if not imdb_id:
        return jsonify({})
    try:
        data = fetch_json(f"https://v3-cinemeta.strem.io/meta/{kind}/{urllib.parse.quote(imdb_id)}.json")
        meta = data.get("meta") or {}
        return jsonify({
            "titulo": meta.get("name") or "",
            "ano": meta.get("releaseInfo") or meta.get("year") or "",
            "capa": meta.get("poster") or "",
            "fundo": meta.get("background") or "",
            "sinopse": meta.get("description") or "",
            "generos": meta.get("genres") or [],
        })
    except Exception:
        return jsonify({})


@app.route("/api/traduzir")
def traduzir():
    texto = (request.args.get("texto") or "").strip()
    if not texto:
        return jsonify({"texto": ""})
    try:
        from deep_translator import GoogleTranslator
        traduzido = GoogleTranslator(source="auto", target="pt").translate(texto[:4500])
        return jsonify({"texto": traduzido or texto})
    except Exception:
        return jsonify({"texto": texto})


@app.route("/api/jogos")
def jogos():
    """Jogos do dia (TheSportsDB) para o gerador de banner de jogos."""
    import datetime
    dia = (request.args.get("dia") or datetime.date.today().isoformat()).strip()
    try:
        data = fetch_json(f"https://www.thesportsdb.com/api/v1/json/123/eventsday.php?d={urllib.parse.quote(dia)}&s=Soccer")
        eventos = []
        for e in (data.get("events") or []):
            eventos.append({
                "casa": e.get("strHomeTeam") or "",
                "fora": e.get("strAwayTeam") or "",
                "liga": e.get("strLeague") or "",
                "hora": (e.get("strTime") or "")[:5],
                "data": e.get("dateEvent") or dia,
                "escudo_casa": e.get("strHomeTeamBadge") or "",
                "escudo_fora": e.get("strAwayTeamBadge") or "",
                "liga_badge": e.get("strLeagueBadge") or "",
            })
        return jsonify({"dia": dia, "jogos": eventos})
    except Exception:
        return jsonify({"dia": dia, "jogos": []})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
