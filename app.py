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
    """Jogos do dia do mundo inteiro (feminino e masculino) + onde assistir no Brasil.

    Regra diária (Iza, 2026-12-10): puxar TODOS os jogos que as fontes
    listarem no dia, sem filtrar só destaques. Fontes mescladas e
    deduplicadas a cada chamada, sem cache: ESPN geral + Brasil/pt +
    ligas brasileiras/estaduais, Livescore, OneFootball e TheSportsDB.
    Destaques (Brasil, feminino brasileiro, Europa/Conference, ligas
    grandes) vêm primeiro; a lista completa fica com rolagem e busca.
    Canal só quando confirmado por broadcast brasileiro da fonte ou
    pelo mapa da competição; sem confirmação, sem canal inventado.
    """
    import datetime, unicodedata
    from concurrent.futures import ThreadPoolExecutor
    dia = (request.args.get("dia") or request.args.get("d")
           or datetime.date.today().isoformat()).strip()
    BRT = datetime.timezone(datetime.timedelta(hours=-3))

    canais_br = [
        (r"globoplay", "Globoplay"), (r"\bge\s*tv\b", "ge TV"),
        (r"sportv", "sportv"), (r"premiere", "Premiere"),
        (r"caz[eé]\s*tv", "CazéTV"), (r"tnt", "TNT"),
        (r"hbo\s*max|\bmax\b", "HBO Max"), (r"disney", "Disney+"),
        (r"prime\s*video|amazon", "Prime Video"), (r"paramount", "Paramount+"),
        (r"bandsports", "BandSports"), (r"canal\s*goat|\bgoat\b", "Canal GOAT"),
        (r"redetv", "RedeTV!"), (r"\bsbt\b", "SBT"),
        (r"record\s*news", "Record News"), (r"record", "Record"),
        (r"\bband\b", "Band"), (r"espn\s*4", "ESPN 4"), (r"espn", "ESPN"),
        (r"globo", "Globo"),
        (r"apple\s*tv", "Apple TV+"), (r"netflix", "Netflix"),
        (r"onefootball", "OneFootball"), (r"youtube", "YouTube"),
        (r"n\s*sports|nsports", "N Sports"), (r"xsports", "XSports"),
        (r"tv\s*brasil", "TV Brasil"), (r"cultura", "TV Cultura"),
        (r"dazn", "DAZN"), (r"nosso\s*futebol", "Nosso Futebol"),
        (r"\btve\b", "TVE"), (r"fcf\s*tv", "FCF TV"),
        (r"verdes\s*mares", "TV Verdes Mares"), (r"anhanguera", "TV Anhanguera"),
        (r"brasil\s*central", "TV Brasil Central"), (r"nsc\s*tv", "NSC TV"),
    ]
    def canon(nome):
        n = (nome or "").strip()
        for padrao, oficial in canais_br:
            if re.search(padrao, n, re.I):
                return oficial
        return ""
    def canais_do_texto(txt):
        out = []
        for parte in re.split(r"[,;/]|\s+e\s+", txt or "", flags=re.I):
            c = canon(parte)
            if c and c not in out:
                out.append(c)
        return out
    def junta_canais(*textos):
        out = []
        for txt in textos:
            for c in canais_do_texto(txt):
                if c not in out:
                    out.append(c)
        if len(out) > 1:
            return ", ".join(out[:-1]) + " e " + out[-1]
        return out[0] if out else ""
    def canais_broadcast(comp, ev):
        # Só broadcast brasileiro confirmado: geoBroadcasts região BR/pt.
        # broadcasts genéricos da ESPN são dos EUA (ex.: Paramount+ na
        # Europa League) e NÃO valem como canal no Brasil.
        nomes = []
        def add(n):
            c = canon(n or "")
            if c and c not in nomes:
                nomes.append(c)
        def scan(lista):
            for b in lista or []:
                if not isinstance(b, dict):
                    continue
                regiao = str(b.get("region") or "").lower()
                lingua = str(b.get("lang") or "").lower()
                if regiao not in ("br", "brazil", "brasil") and lingua not in ("pt", "pt-br"):
                    continue
                for n in b.get("names") or []:
                    add(n)
                add(b.get("name")); add(b.get("station")); add(b.get("channel"))
                media = b.get("media") or {}
                if isinstance(media, dict):
                    add(media.get("shortName")); add(media.get("name")); add(media.get("slug"))
        for fonte in (comp, ev):
            if isinstance(fonte, dict):
                scan(fonte.get("geoBroadcasts"))
        return ", ".join(nomes)

    onde_map = [
        # Feminino brasileiro primeiro, antes de qualquer regra genérica.
        ("paulistão feminino", "sportv, Record News, HBO Max e CazéTV"),
        ("paulista feminino", "sportv, Record News, HBO Max e CazéTV"),
        ("paulistão f", "sportv, Record News, HBO Max e CazéTV"),
        ("libertadores feminina", "sportv, Globoplay e CazéTV"),
        ("brasileirão feminino", "Globo, sportv, TV Brasil e CazéTV"),
        ("brasileiro feminino", "Globo, sportv, TV Brasil e CazéTV"),
        ("copa do nordeste", "SBT, ESPN e Disney+"),
        ("copa verde", "TV Brasil e Band"),
        ("série c", "Band, DAZN e Nosso Futebol"), ("serie c", "Band, DAZN e Nosso Futebol"),
        ("série d", "TV Brasil"), ("serie d", "TV Brasil"),
        ("mineiro", "Globo, sportv e Premiere"), ("gaúcho", "Globo, sportv e Premiere"),
        ("gaucho", "Globo, sportv e Premiere"), ("paulista", "Record, CazéTV e HBO Max"),
        ("paulistão", "Record, CazéTV e HBO Max"),
        ("carioca", "Band, sportv e Premiere"), ("baiano", "TVE"),
        ("pernambucano", "Globo e sportv"), ("cearense", "TV Verdes Mares, TV Ceará e FCF TV"),
        ("goiano", "TV Brasil Central e TV Anhanguera"),
        ("paranaense", "Record e N Sports"), ("catarinense", "NSC TV e sportv"),
        ("champions league", "SBT, TNT e HBO Max"),
        ("liga europa", "CazéTV"), ("europa league", "CazéTV"),
        ("conference league", "CazéTV"), ("conference", "CazéTV"),
        ("league one", "ESPN 4 e Disney+"),
        ("brasileir", "Globo, sportv, Premiere e CazéTV"),
        ("copa do brasil", "Globo, sportv, Premiere e Prime Video"),
        ("libertadores", "Globo, ESPN, Disney+ e Paramount+"),
        ("sul-americana", "SBT, ESPN, Disney+ e Paramount+"),
        ("sudamericana", "SBT, ESPN, Disney+ e Paramount+"),
        ("premier league", "ESPN e Disney+"), ("la liga", "ESPN e Disney+"),
        ("serie a", "ESPN e Disney+"), ("italiano", "ESPN e Disney+"),
        ("bundesliga", "CazéTV, sportv e OneFootball"),
        ("ligue 1", "CazéTV e Disney+"), ("português", "ESPN e Disney+"),
        ("holandês", "Disney+"), ("eredivisie", "Disney+"),
        ("argentino", "ESPN e Disney+"), ("mexicano", "Disney+"),
        ("saudi", "Canal GOAT e BandSports"), ("arábia", "Canal GOAT e BandSports"),
        ("arabia", "Canal GOAT e BandSports"), ("mls", "Apple TV+"),
        ("nba", "ESPN, Disney+ e Prime Video"),
        ("intercontinental", "Globo, sportv, Globoplay, ge TV e CazéTV"),
        ("mundial de clubes", "Globo, sportv, Globoplay, ge TV e CazéTV"),
        ("fifa club", "Globo, sportv, Globoplay, ge TV e CazéTV"),
        ("copa do mundo", "Globo, sportv e CazéTV"),
        ("world cup", "Globo, sportv e CazéTV"),
        ("copa américa", "Globo, sportv e Disney+"),
        ("nations league", "sportv e Disney+"), ("eurocopa", "Globo, sportv e CazéTV"),
        ("copa ouro", "ESPN e Disney+"), ("gold cup", "ESPN e Disney+"),
        ("copa africana", "BandSports e Canal GOAT"),
        ("recopa", "ESPN e Disney+"), ("supercopa", "Globo, sportv e Prime Video"),
        ("eliminatórias", "Globo e sportv"), ("seleção brasileira", "Globo e sportv"),
    ]
    def mapa_canais(liga, pais=""):
        l = (liga or "").lower()
        p = (pais or "").lower()
        # Egípcio: "Egyptian Premier League" não é a Premier League inglesa;
        # sem canal confirmado pela fonte, fica sem canal.
        if "egypt" in l or "egito" in l or "egípcio" in l or "egito" in p or "egypt" in p:
            return ""
        # Premier League só a inglesa; saudita feminina/outras não herdam canal.
        if "premier league" in l and not (l.strip() in ("premier league", "english premier league")
                                          and "women" not in l and "saudi" not in l
                                          and p in ("", "inglaterra", "england")):
            if "saudi" in l:
                return "Canal GOAT e BandSports" if "women" not in l else ""
            return ""
        # Ligue 1 só a francesa.
        if "ligue 1" in l and p and not any(x in p for x in ("fran", "france")):
            return ""
        return next((v for k, v in onde_map if k in l), "")

    def sem_acento(s):
        return unicodedata.normalize("NFD", s or "").encode("ascii", "ignore").decode().lower()
    _lixo = {"fc", "sc", "ec", "ac", "cf", "club", "clube", "women", "woman",
             "feminino", "femenil", "al", "as", "the", "de", "do", "da", "egy"}
    _alias = [("estrela vermelha", "red star"), ("saburtalo tbilisi", "iberia"),
              ("amesterdao", "amsterdam"), ("salzburgo", "salzburg"), ("praga", "prague"),
              ("franca", "france"), ("italia", "italy"), ("espanha", "spain"),
              ("alemanha", "germany"), ("inglaterra", "england"), ("hearts", "heart"),
              ("copenhage", "copenhagen"), ("kuopian palloseura", "kups"),
              ("freiburgo", "freiburg"), ("munique", "munich"), ("londres", "london")]
    def tokens_time(nome):
        txt = sem_acento(nome)
        for de, para in _alias:
            txt = txt.replace(de, para)
        toks = {t for t in re.split(r"[^a-z0-9]+", txt) if t and t not in _lixo}
        toks.discard("u17"); toks.discard("sub17"); toks.discard("sub")
        if "st" in toks:
            toks.discard("st"); toks.add("sint")
        return toks
    def mesmo_time(a, b):
        ta, tb = tokens_time(a), tokens_time(b)
        if not ta or not tb:
            return False
        if ta == tb or ta <= tb or tb <= ta:
            return True
        return len(ta & tb) / max(1, len(ta | tb)) >= 0.5
    def parse_hora(txt):
        s = (txt or "").strip()
        if not s:
            return None
        try:
            if re.fullmatch(r"\d{14}", s):  # Livescore Esd: relógio UTC+3
                return (datetime.datetime.strptime(s, "%Y%m%d%H%M%S")
                        - datetime.timedelta(hours=3)).replace(tzinfo=datetime.timezone.utc)
            d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T", 1))
            if d.tzinfo is None:
                d = d.replace(tzinfo=datetime.timezone.utc)
            return d
        except Exception:
            return None
    def eh_feminino(item):
        txt = sem_acento(" ".join([item.get("liga") or "", item.get("casa") or "",
                                   item.get("fora") or ""]))
        return bool(re.search(r"women|feminino|femenil|paulistao f\b|liga f\b|womens|ncaaw", txt))
    _top = ["brasil", "brazil", "brasileir", "copa do brasil", "libertadores",
            "sul-americana", "sudamericana", "feminino", "paulistao", "paulista",
            "carioca", "mineiro", "gaucho", "baiano", "pernambucano", "cearense",
            "goiano", "paranaense", "catarinense", "europa league", "liga europa",
            "conference", "champions league", "premier league", "la liga",
            "serie a", "bundesliga", "ligue 1", "primeira liga", "mls",
            "copa do mundo", "world cup", "selecao brasileira"]
    def eh_destaque(item):
        txt = sem_acento(" ".join([item.get("liga") or "", item.get("pais") or ""]))
        return any(k in txt for k in _top)

    eventos = []
    def add_evento(item):
        if not item.get("casa") or not item.get("fora"):
            return
        if sem_acento(item["casa"]).strip() in ("guest", "tbd") or sem_acento(item["fora"]).strip() in ("guest", "tbd"):
            return
        quando = parse_hora(item.get("hora"))
        if quando is not None and quando.astimezone(BRT).date().isoformat() != dia:
            return  # só jogos de hoje no horário de Brasília
        if quando is not None:
            item["hora"] = quando.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        item["onde_assistir"] = junta_canais(item.get("onde_assistir") or "",
                                             mapa_canais(item.get("liga"), item.get("pais")))
        for atual in eventos:
            par_igual = ((mesmo_time(atual["casa"], item["casa"]) and mesmo_time(atual["fora"], item["fora"]))
                         or (mesmo_time(atual["casa"], item["fora"]) and mesmo_time(atual["fora"], item["casa"])))
            if not par_igual:
                # Fontes traduzem nomes (Freiburgo/Freiburg, Espanha/Spain):
                # mesmo horário + um dos times igual = mesma partida.
                outro_tmp = parse_hora(atual.get("hora"))
                um_igual = (mesmo_time(atual["casa"], item["casa"]) or mesmo_time(atual["fora"], item["fora"])
                            or mesmo_time(atual["casa"], item["fora"]) or mesmo_time(atual["fora"], item["casa"]))
                if not (quando and outro_tmp and abs((quando - outro_tmp).total_seconds()) <= 300 and um_igual):
                    continue
            outro = parse_hora(atual.get("hora"))
            if quando and outro and abs((quando - outro).total_seconds()) > 3 * 3600:
                continue
            atual["onde_assistir"] = junta_canais(atual.get("onde_assistir") or "",
                                                  item.get("onde_assistir") or "")
            for campo in ("escudo_casa", "escudo_fora", "pais", "status"):
                if not atual.get(campo) and item.get(campo):
                    atual[campo] = item[campo]
            if (not atual.get("liga") or atual["liga"] == "Futebol") and item.get("liga"):
                atual["liga"] = item["liga"]
            return
        eventos.append(item)

    ymd = dia.replace("-", "")
    espn_slugs = ["all", "bra.1", "bra.2", "bra.copa_do_brazil", "bra.camp.paulista",
                  "bra.camp.carioca", "bra.camp.gaucho", "bra.camp.mineiro",
                  "uefa.europa", "uefa.europa.conf", "eng.3", "ksa.1"]
    urls_espn = [f"https://site.api.espn.com/apis/site/v2/sports/soccer/all/scoreboard?dates={ymd}&limit=1000&region=br&lang=pt",
                 f"https://site.api.espn.com/apis/site/v2/sports/soccer/all/scoreboard?dates={ymd}&limit=1000"]
    urls_espn += [f"https://site.api.espn.com/apis/site/v2/sports/soccer/{s}/scoreboard?dates={ymd}&limit=200&region=br&lang=pt"
                  for s in espn_slugs[1:]]

    def busca_espn(url):
        try:
            return fetch_json(url).get("events") or []
        except Exception:
            return []
    def busca_livescore():
        try:
            req = urllib.request.Request(
                f"https://prod-public-api.livescore.com/v1/api/app/date/soccer/{ymd}/3?MD=1&countryCode=BR&locale=pt",
                headers={"User-Agent": "Mozilla/5.0", "Referer": "https://www.livescore.com/"})
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read().decode("utf-8", "ignore")).get("Stages") or []
        except Exception:
            return []
    def busca_onefootball():
        try:
            req = urllib.request.Request(
                f"https://onefootball.com/en/matches?date={dia}",
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            with urllib.request.urlopen(req, timeout=15) as r:
                html = r.read().decode("utf-8", "ignore")
            m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
            return json.loads(m.group(1)) if m else {}
        except Exception:
            return {}
    def busca_tsdb():
        try:
            return fetch_json(f"https://www.thesportsdb.com/api/v1/json/123/eventsday.php?d={urllib.parse.quote(dia)}&s=Soccer").get("events") or []
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=8) as pool:
        fut_espn = [pool.submit(busca_espn, u) for u in urls_espn]
        fut_live = pool.submit(busca_livescore)
        fut_one = pool.submit(busca_onefootball)
        fut_tsdb = pool.submit(busca_tsdb)
        listas_espn = [f.result() for f in fut_espn]
        stages = fut_live.result()
        one_data = fut_one.result()
        tsdb_eventos = fut_tsdb.result()

    for lista in listas_espn:
        for e in lista:
            c = (e.get("competitions") or [{}])[0]
            comp = c.get("competitors") or []
            casa = next((x for x in comp if x.get("homeAway") == "home"), comp[0] if comp else {})
            fora = next((x for x in comp if x.get("homeAway") == "away"), comp[1] if len(comp) > 1 else {})
            liga = (c.get("altGameNote") or "").split(",")[0].strip()
            add_evento({
                "casa": (casa.get("team") or {}).get("displayName") or "",
                "fora": (fora.get("team") or {}).get("displayName") or "",
                "liga": liga, "pais": "", "hora": e.get("date") or "", "data": dia,
                "escudo_casa": (casa.get("team") or {}).get("logo") or "",
                "escudo_fora": (fora.get("team") or {}).get("logo") or "",
                "onde_assistir": canais_broadcast(c, e),
                "status": ((e.get("status") or {}).get("type") or {}).get("description") or "",
            })

    for st in stages:
        pais = st.get("CompD") or st.get("Cnm") or ""
        cnm, snm = st.get("Cnm") or "", st.get("Snm") or ""
        if st.get("Ccd") == "europa-league":
            liga = "Europa League"
        elif "conference" in (st.get("Ccd") or "") or "conference" in cnm.lower():
            liga = "Conference League"
        elif snm and snm not in ("League Stage",) and cnm != snm:
            liga = snm
        else:
            liga = cnm or snm or "Futebol"
        for e in st.get("Events") or []:
            t1 = (e.get("T1") or [{}])[0]
            t2 = (e.get("T2") or [{}])[0]
            add_evento({
                "casa": t1.get("Nm") or "", "fora": t2.get("Nm") or "",
                "liga": liga, "pais": pais, "hora": str(e.get("Esd") or ""), "data": dia,
                "escudo_casa": "", "escudo_fora": "", "onde_assistir": "", "status": "",
            })

    def walk_one(x):
        if isinstance(x, dict):
            if x.get("matchId") and isinstance(x.get("homeTeam"), dict):
                liga = x.get("competitionName") or ""
                try:
                    liga = liga or x["trackingEvents"][0]["typedServerParameter"]["competition"]["value"]
                except Exception:
                    pass
                add_evento({
                    "casa": x["homeTeam"].get("name") or "",
                    "fora": (x.get("awayTeam") or {}).get("name") or "",
                    "liga": liga or "Futebol", "pais": "",
                    "hora": x.get("kickoff") or "", "data": dia,
                    "escudo_casa": ((x["homeTeam"].get("imageObject") or {}).get("path") or ""),
                    "escudo_fora": (((x.get("awayTeam") or {}).get("imageObject") or {}).get("path") or ""),
                    "onde_assistir": "", "status": "",
                })
            for v in x.values():
                walk_one(v)
        elif isinstance(x, list):
            for v in x:
                walk_one(v)
    walk_one(one_data)

    for e in tsdb_eventos:
        if (e.get("strSport") or "Soccer") != "Soccer":
            continue
        add_evento({
            "casa": e.get("strHomeTeam") or "", "fora": e.get("strAwayTeam") or "",
            "liga": e.get("strLeague") or "Futebol", "pais": e.get("strCountry") or "",
            "hora": e.get("strTimestamp") or "", "data": dia,
            "escudo_casa": e.get("strHomeTeamBadge") or "",
            "escudo_fora": e.get("strAwayTeamBadge") or "",
            "onde_assistir": e.get("strTVStation") or "", "status": "",
        })

    for item in eventos:
        item["genero"] = "feminino" if eh_feminino(item) else "masculino"
        item["destaque"] = eh_destaque(item)
    eventos.sort(key=lambda i: (0 if i["destaque"] else 1,
                                parse_hora(i.get("hora")) or datetime.datetime.max.replace(tzinfo=datetime.timezone.utc),
                                i.get("liga") or "", i.get("casa") or ""))
    resp = jsonify({"dia": dia, "jogos": eventos, "total": len(eventos),
                    "femininos": sum(1 for i in eventos if i["genero"] == "feminino"),
                    "masculinos": sum(1 for i in eventos if i["genero"] == "masculino")})
    resp.headers["Cache-Control"] = "no-store"
    return resp

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
