import os, json, urllib.request, urllib.parse
from flask import Flask, render_template, request, jsonify, send_file, abort

app = Flask(__name__)

def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/netplay-tv.apk")
def download_apk():
    path=os.path.join(os.path.dirname(__file__),"netplay-tv.apk")
    if not os.path.isfile(path): abort(404)
    return send_file(path,mimetype="application/vnd.android.package-archive",as_attachment=True,download_name="netplay-tv.apk")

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
    # 1) Google Translate (endpoint público)
    try:
        url = "https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=pt-BR&dt=t&q=" + urllib.parse.quote(texto[:4500])
        data = fetch_json(url)
        traduzido = "".join(seg[0] for seg in (data[0] or []) if seg and seg[0])
        if traduzido and traduzido.strip().lower() != texto.strip().lower():
            return jsonify({"texto": traduzido})
    except Exception:
        pass
    # 2) deep-translator
    try:
        from deep_translator import GoogleTranslator
        traduzido = GoogleTranslator(source="auto", target="pt").translate(texto[:4500])
        if traduzido and traduzido.strip().lower() != texto.strip().lower():
            return jsonify({"texto": traduzido})
    except Exception:
        pass
    # 3) MyMemory
    try:
        url = "https://api.mymemory.translated.net/get?langpair=en|pt-BR&q=" + urllib.parse.quote(texto[:500])
        data = fetch_json(url)
        traduzido = ((data.get("responseData") or {}).get("translatedText") or "")
        if traduzido and "MYMEMORY WARNING" not in traduzido:
            return jsonify({"texto": traduzido})
    except Exception:
        pass
    return jsonify({"texto": texto})

@app.route("/api/jogos")
def jogos():
    """Jogos do dia (ESPN, mesma base dos resultados do Google) + onde assistir no Brasil."""
    import datetime
    dia = (request.args.get("dia") or datetime.date.today().isoformat()).strip()
    onde_map = [
        ("champions league", "SBT, TNT e HBO Max"),
        ("europa league", "CazéTV e Disney+"),
        ("conference league", "CazéTV e Disney+"),
        ("brasileir", "Globo, sportv, Premiere e CazéTV"),
        ("copa do brasil", "Globo, sportv, Premiere e Amazon Prime Video"),
        ("libertadores", "Globo, ESPN e Disney+"),
        ("sul-americana", "SBT, ESPN e Disney+"),
        ("premier league", "ESPN e Disney+"),
        ("la liga", "ESPN e Disney+"),
        ("serie a", "ESPN e Disney+"),
        ("bundesliga", "CazéTV, sportv e OneFootball"),
        ("ligue 1", "CazéTV e Disney+"),
        ("nba", "ESPN, Disney+ e Prime Video"),
    ]
    eventos = []
    try:
        ymd = dia.replace("-", "")
        data = fetch_json(f"https://site.api.espn.com/apis/site/v2/sports/soccer/all/scoreboard?dates={ymd}")
        for e in (data.get("events") or []):
            c = (e.get("competitions") or [{}])[0]
            comp = c.get("competitors") or []
            casa = next((x for x in comp if x.get("homeAway") == "home"), comp[0] if comp else {})
            fora = next((x for x in comp if x.get("homeAway") == "away"), comp[1] if len(comp) > 1 else {})
            liga = (c.get("altGameNote") or "").split(",")[0].strip()
            onde = next((v for k, v in onde_map if k in liga.lower()), "")
            if not onde:
                nomes = []
                for b in (c.get("broadcasts") or []):
                    nomes += b.get("names") or []
                onde = ", ".join(nomes)
            status = ((e.get("status") or {}).get("type") or {}).get("description") or ""
            eventos.append({
                "casa": (casa.get("team") or {}).get("displayName") or "",
                "fora": (fora.get("team") or {}).get("displayName") or "",
                "liga": liga,
                "hora": e.get("date") or "",
                "data": dia,
                "escudo_casa": (casa.get("team") or {}).get("logo") or "",
                "escudo_fora": (fora.get("team") or {}).get("logo") or "",
                "onde_assistir": onde,
                "status": status,
            })
    except Exception:
        pass
    if not eventos:
        try:
            data = fetch_json(f"https://www.thesportsdb.com/api/v1/json/123/eventsday.php?d={urllib.parse.quote(dia)}&s=Soccer")
            for e in (data.get("events") or []):
                eventos.append({
                    "casa": e.get("strHomeTeam") or "", "fora": e.get("strAwayTeam") or "",
                    "liga": e.get("strLeague") or "", "hora": e.get("strTimestamp") or "",
                    "data": dia, "escudo_casa": e.get("strHomeTeamBadge") or "",
                    "escudo_fora": e.get("strAwayTeamBadge") or "",
                    "onde_assistir": e.get("strTVStation") or "", "status": "",
                })
        except Exception:
            pass
    return jsonify({"dia": dia, "jogos": eventos})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
