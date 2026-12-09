import os, json, urllib.request, urllib.parse
from flask import Flask, render_template, request, jsonify, send_file, abort

app = Flask(__name__)

# ===== Login do Guia (telefone + senha, aprovação da Iza) =====
import re, sqlite3, secrets, datetime
from functools import wraps
from flask import session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app.secret_key = os.environ.get("GUIA_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.environ.get("RAILWAY_ENVIRONMENT")),
                  PERMANENT_SESSION_LIFETIME=datetime.timedelta(days=30))

DATABASE_URL = os.environ.get("DATABASE_URL", "")
DATA_DIR = (os.environ.get("GUIA_DATA_DIR") or os.environ.get("RAILWAY_VOLUME_MOUNT_PATH")
            or os.path.join(os.path.dirname(__file__), "data"))

def db():
    if DATABASE_URL:
        import psycopg2, psycopg2.extras
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        conn = psycopg2.connect(url, cursor_factory=psycopg2.extras.RealDictCursor)
        return conn, "%s"
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(os.path.join(DATA_DIR, "guia.db"))
    conn.row_factory = sqlite3.Row
    return conn, "?"

def db_init():
    conn, _ = db(); cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS revendedores(
        telefone TEXT PRIMARY KEY, nome TEXT, senha_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pendente', criado_em TEXT, atualizado_em TEXT)""")
    conn.commit(); conn.close()

try:
    db_init()
except Exception as e:
    print("guia db_init erro:", e)

def norm_phone(p):
    d = re.sub(r"\D", "", p or "")
    if d.startswith("55") and len(d) > 11: d = d[2:]
    return d

def get_user(tel):
    conn, ph = db(); cur = conn.cursor()
    cur.execute(f"SELECT * FROM revendedores WHERE telefone={ph}", (tel,))
    row = cur.fetchone(); conn.close()
    return dict(row) if row else None

def set_status(tel, status):
    conn, ph = db(); cur = conn.cursor()
    cur.execute(f"UPDATE revendedores SET status={ph}, atualizado_em={ph} WHERE telefone={ph}",
                (status, datetime.datetime.now().isoformat(timespec="seconds"), tel))
    conn.commit(); conn.close()

PUBLIC_PATHS = {"/login", "/cadastro", "/admin/login", "/health", "/favicon.ico"}

@app.before_request
def exigir_login():
    if request.path in PUBLIC_PATHS or request.path.startswith("/static/"):
        return None
    if request.path.startswith("/admin"):
        if session.get("admin"): return None
        return redirect(url_for("admin_login"))
    tel = session.get("telefone")
    if tel:
        u = get_user(tel)
        if u and u["status"] == "aprovado":
            return None
        session.clear()
    if request.path.startswith("/api/"):
        return jsonify({"erro": "login necessário"}), 401
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    erro = None
    if request.method == "POST":
        tel = norm_phone(request.form.get("telefone"))
        u = get_user(tel) if tel else None
        if not u or not check_password_hash(u["senha_hash"], request.form.get("senha") or ""):
            erro = "Telefone ou senha incorretos."
        elif u["status"] == "pendente":
            erro = "Seu cadastro foi recebido e está aguardando aprovação. Assim que for aprovado, é só entrar aqui."
        elif u["status"] != "aprovado":
            erro = "Seu acesso não foi aprovado. Fale com a equipe NETPLAY TV no WhatsApp."
        else:
            session.clear(); session.permanent = True; session["telefone"] = tel
            return redirect("/")
    return render_template("login.html", modo="login", erro=erro,
                           ok=request.args.get("ok"))

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    erro = None
    if request.method == "POST":
        nome = (request.form.get("nome") or "").strip()
        tel = norm_phone(request.form.get("telefone"))
        senha = request.form.get("senha") or ""
        if len(nome) < 2: erro = "Digite seu nome."
        elif len(tel) < 10 or len(tel) > 11: erro = "Digite um telefone válido com DDD."
        elif len(senha) < 6: erro = "A senha precisa ter pelo menos 6 caracteres."
        elif get_user(tel): erro = "Esse telefone já tem cadastro. É só entrar."
        else:
            conn, ph = db(); cur = conn.cursor()
            now = datetime.datetime.now().isoformat(timespec="seconds")
            cur.execute(f"INSERT INTO revendedores(telefone,nome,senha_hash,status,criado_em,atualizado_em) VALUES({ph},{ph},{ph},'pendente',{ph},{ph})",
                        (tel, nome, generate_password_hash(senha), now, now))
            conn.commit(); conn.close()
            return redirect(url_for("login", ok="Cadastro enviado! Aguarde a aprovação para entrar."))
    return render_template("login.html", modo="cadastro", erro=erro)

@app.route("/sair")
def sair():
    session.clear(); return redirect(url_for("login"))

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    erro = None
    if request.method == "POST":
        esperado = os.environ.get("GUIA_ADMIN_PASSWORD", "")
        if esperado and secrets.compare_digest(request.form.get("senha") or "", esperado):
            session.clear(); session.permanent = True; session["admin"] = True
            return redirect(url_for("admin"))
        erro = "Senha incorreta." if esperado else "Admin não configurado: defina GUIA_ADMIN_PASSWORD nas Variables do Railway."
    return render_template("login.html", modo="admin", erro=erro)

@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST":
        tel = norm_phone(request.form.get("telefone"))
        acao = request.form.get("acao")
        if tel and acao in ("aprovado", "recusado", "pendente"):
            set_status(tel, acao)
        return redirect(url_for("admin"))
    conn, _ = db(); cur = conn.cursor()
    cur.execute("SELECT telefone,nome,status,criado_em FROM revendedores ORDER BY CASE status WHEN 'pendente' THEN 0 WHEN 'aprovado' THEN 1 ELSE 2 END, criado_em DESC")
    users = [dict(r) for r in cur.fetchall()]; conn.close()
    return render_template("admin.html", users=users)

@app.route("/admin/sair")
def admin_sair():
    session.clear(); return redirect(url_for("admin_login"))
# ===== fim login =====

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
        ("intercontinental", "Globo, sportv, Globoplay, ge TV e CazéTV"),
        ("mundial de clubes", "Globo, sportv, Globoplay, ge TV e CazéTV"),
        ("fifa club", "Globo, sportv, Globoplay, ge TV e CazéTV"),
        ("copa do mundo", "Globo, sportv e CazéTV"),
        ("world cup", "Globo, sportv e CazéTV"),
        ("copa américa", "Globo, sportv e Disney+"),
        ("recopa", "ESPN e Disney+"),
        ("supercopa", "Globo, sportv e Prime Video"),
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
                    for n in (b.get("names") or []):
                        if any(k in n.lower() for k in ("globo","sportv","premiere","sbt","record","band","espn","tnt","cazé","disney","hbo","prime","paramount","ge tv")) and n not in nomes:
                            nomes.append(n)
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
