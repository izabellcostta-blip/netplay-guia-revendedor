import os, json, urllib.request, urllib.parse
from flask import Flask, render_template, request, jsonify, send_file, abort
from assets import LOGO_TRANSPARENTE_B64, LOGO_OFICIAL_B64
import base64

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

PUBLIC_PATHS = {"/login", "/cadastro", "/admin/login", "/health", "/favicon.ico", "/favicon-32.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/icon-192.png", "/icon-512.png", "/manifest.webmanifest", "/manifest-admin.webmanifest", "/netplay-tv-pc.exe", "/netplay-tv.apk", "/logo-netplay-transparente.png", "/logo-netplay-oficial.jpg"}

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
            erro = "Seu acesso não foi aprovado. Entre em contato com o seu Master."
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
        elif len(tel) < 10 or len(tel) > 15: erro = "Digite um telefone válido com código do país/DDD."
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

def fetch_json(url, tentativas=2, timeout=12):
    """GET JSON com uma nova tentativa: fonte estável não pode cair por
    um soluço de rede. Sem cache: sempre busca o dado atual."""
    ultimo = None
    for _ in range(max(1, tentativas)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8", "ignore"))
        except Exception as e:
            ultimo = e
    raise ultimo

@app.route("/")
def index():
    resp = app.make_response(render_template("index.html"))
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp

# ===== Banners de Divulgação (artes prontas azul neon, sem número/preço) =====
# Servidas pelo próprio app, atrás do login (a rota não é pública nem
# /static/, então o exigir_login protege). Lista fechada de arquivos.
BANNERS_DIVULGACAO = {
    "entretenimento-natal.jpg": "netplay-entretenimento-natal.jpg",
    "seu-momento-cinema.jpg": "netplay-seu-momento-cinema.jpg",
    "em-um-so-lugar-streamings.jpg": "netplay-em-um-so-lugar-streamings.jpg",
    "todos-os-streamings.jpg": "netplay-todos-os-streamings.jpg",
}

@app.route("/banners/<nome>")
def banner_divulgacao(nome):
    download_name = BANNERS_DIVULGACAO.get(nome)
    if not download_name:
        abort(404)
    path = os.path.join(os.path.dirname(__file__), "static", "banners", nome)
    if not os.path.isfile(path):
        abort(404)
    baixar = request.args.get("download") == "1"
    resp = send_file(path, mimetype="image/jpeg", as_attachment=baixar,
                     download_name=download_name, max_age=86400)
    resp.headers["Cache-Control"] = "private, max-age=86400"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp

def _servir_fundo_banner(nome):
    # Fundo oficial dos geradores, atrás do login (exigir_login protege).
    path = os.path.join(os.path.dirname(__file__), "static", nome)
    if not os.path.isfile(path):
        abort(404)
    resp = send_file(path, mimetype="image/jpeg", max_age=86400)
    resp.headers["Cache-Control"] = "private, max-age=86400"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp

@app.route("/fundo-banner.jpg")
def fundo_banner():
    # Quadrado 1:1
    return _servir_fundo_banner("fundo-banner.jpg")

@app.route("/fundo-banner-story.jpg")
def fundo_banner_story():
    # Story 9:16 aprovado por Iza em 2026-12-10 23:28
    return _servir_fundo_banner("fundo-banner-story.jpg")

@app.route("/fundo-jogos.jpg")
def fundo_jogos():
    # Quadrado 1:1 Jogos do Dia aprovado por Iza em 2026-12-11
    return _servir_fundo_banner("fundo-jogos.jpg")

@app.route("/fundo-jogos-story.jpg")
def fundo_jogos_story():
    # Story 9:16 Jogos do Dia aprovado por Iza em 2026-12-11
    return _servir_fundo_banner("fundo-jogos-story.jpg")


@app.route("/logo-netplay-transparente.png")
def logo_transparente():
    from flask import Response
    return Response(base64.b64decode(LOGO_TRANSPARENTE_B64), mimetype="image/png", headers={"Cache-Control":"private, max-age=86400"})

@app.route("/logo-netplay-oficial.jpg")
def logo_oficial():
    from flask import Response
    return Response(base64.b64decode(LOGO_OFICIAL_B64), mimetype="image/jpeg", headers={"Cache-Control":"private, max-age=86400"})

@app.route("/netplay-tv.apk")
def download_apk():
    path=os.path.join(os.path.dirname(__file__),"netplay-tv.apk")
    if not os.path.isfile(path): abort(404)
    return send_file(path,mimetype="application/vnd.android.package-archive",as_attachment=True,download_name="netplay-tv.apk")

@app.route("/netplay-tv-pc.exe")
def download_pc_exe():
    return redirect("https://github.com/izabellcostta-blip/netplay-guia-revendedor/releases/download/pc-v6/NetPlayTV-Setup.exe")

@app.route("/health")
def health():
    return {"ok": True, "app": "NETPLAY TV - Guia do Revendedor"}

from flask import Response
from icones import icone_bytes

def _icone(nome, mimetype):
    return Response(icone_bytes(nome), mimetype=mimetype,
                    headers={"Cache-Control": "public, max-age=86400"})

@app.route("/favicon.ico")
def favicon():
    return _icone("favicon.ico", "image/vnd.microsoft.icon")

@app.route("/favicon-32.png")
def favicon_32():
    return _icone("favicon-32.png", "image/png")

@app.route("/apple-touch-icon.png")
@app.route("/apple-touch-icon-precomposed.png")
def apple_touch_icon():
    return _icone("apple-touch-icon.png", "image/png")

@app.route("/icon-192.png")
def icon_192():
    return _icone("icon-192.png", "image/png")

@app.route("/icon-512.png")
def icon_512():
    return _icone("icon-512.png", "image/png")

def _manifest(nome, curto, start):
    dados = {"name": nome, "short_name": curto, "start_url": start, "scope": "/",
             "display": "standalone", "background_color": "#02040a", "theme_color": "#02040a",
             "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                       {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"}]}
    return Response(json.dumps(dados, ensure_ascii=False), mimetype="application/manifest+json")

@app.route("/manifest.webmanifest")
def manifest():
    return _manifest("Guia do Revendedor NETPLAY TV", "Guia Revendedor", "/")

@app.route("/manifest-admin.webmanifest")
def manifest_admin():
    return _manifest("Aprovações Guia NETPLAY TV", "Aprovações", "/admin")

# ===== Proxy de imagem dos banners (capa/escudos sem contaminar o canvas) =====
# Capa (Cinemeta/TVMaze) e escudos (ESPN/Livescore/TheSportsDB) vêm de
# domínios externos sem CORS: desenhados direto no canvas, o navegador
# bloqueia o PNG ("capa não liberou o download"). Servindo a imagem pelo
# nosso domínio com CORS liberado, o canvas fica limpo e baixa sempre.
# Login: a rota é /api/*, então o exigir_login já protege igual às outras.
import socket, ipaddress
from flask import Response

def _url_imagem_segura(url):
    """Anti-SSRF: só http/https público; bloqueia localhost/IP privado,
    reservado, link-local e multicast, inclusive após redirect."""
    partes = urllib.parse.urlparse(url or "")
    if partes.scheme not in ("http", "https") or not partes.hostname:
        return False
    host = partes.hostname.lower()
    if host in ("localhost",) or host.endswith((".local", ".internal")):
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    if not infos:
        return False
    bloqueadas = [ipaddress.ip_network(r) for r in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
        "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10",
        "ff00::/8")]
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except Exception:
            return False
        if ip.is_unspecified or any(ip.version == rede.version and ip in rede
                                    for rede in bloqueadas):
            return False
    return True

class _RedirectSeguro(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _url_imagem_segura(newurl):
            raise urllib.error.URLError("redirect bloqueado")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

@app.route("/api/imagem")
def imagem_proxy():
    url = (request.args.get("url") or "").strip()
    if not _url_imagem_segura(url):
        return jsonify({"erro": "url de imagem não permitida"}), 400
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
        "Accept": "image/*"})
    opener = urllib.request.build_opener(_RedirectSeguro)
    try:
        with opener.open(req, timeout=12) as r:
            tipo = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            dados = r.read(12 * 1024 * 1024 + 1)
    except Exception:
        return jsonify({"erro": "não consegui buscar a imagem"}), 502
    if len(dados) > 12 * 1024 * 1024:
        return jsonify({"erro": "imagem grande demais"}), 413
    if not tipo.startswith("image/"):
        # alguns CDNs servem octet-stream; confirma pela assinatura do arquivo
        assinaturas = [(b"\xff\xd8\xff", "image/jpeg"), (b"\x89PNG", "image/png"),
                       (b"GIF8", "image/gif"), (b"RIFF", "image/webp"),
                       (b"<svg", "image/svg+xml")]
        tipo = next((t for sig, t in assinaturas if dados.startswith(sig)), "")
        if not tipo:
            return jsonify({"erro": "isso não é uma imagem"}), 415
    resp = Response(dados, content_type=tipo)
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Cache-Control"] = "private, max-age=86400"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp

# ===== Conteúdo (filmes/séries/novelas): fonte principal única =====
# Fonte principal estável e gratuita, sem chave: Cinemeta (catálogo
# mundial com capa, ano, sinopse e lançamentos pelo catálogo "year").
# TVMaze entra só como complemento automático de série/novela quando o
# Cinemeta não traz sinopse ou não encontra a novela brasileira.
# TMDB exigiria chave de API nova; sem chave aprovada, não usamos.
def _sem_html(txt):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", txt or "")).strip()

def _ano_de(valor):
    m = re.search(r"(19|20)\d{2}", str(valor or ""))
    return m.group(0) if m else ""

def _item_conteudo(titulo, ano, capa, fundo, imdb_id, kind, sinopse, lancamento=""):
    return {"titulo": titulo or "", "ano": _ano_de(ano) or (ano or ""),
            "capa": capa or "", "fundo": fundo or capa or "",
            "imdb_id": imdb_id or "", "tipo": kind,
            "sinopse": _sem_html(sinopse), "lancamento": lancamento or ""}

def _cinemeta_busca(kind, q):
    url = f"https://v3-cinemeta.strem.io/catalog/{kind}/top/search={urllib.parse.quote(q)}.json"
    out = []
    for m in (fetch_json(url).get("metas") or [])[:20]:
        out.append(_item_conteudo(m.get("name"), m.get("releaseInfo") or m.get("year"),
                                  m.get("poster"), m.get("background"),
                                  m.get("imdb_id") or m.get("id"), kind,
                                  m.get("description"), m.get("released")))
    return out

def _tvmaze_busca(q):
    out = []
    for item in fetch_json("https://api.tvmaze.com/search/shows?q=" + urllib.parse.quote(q))[:20]:
        sh = item.get("show") or {}
        img = (sh.get("image") or {}).get("original") or (sh.get("image") or {}).get("medium") or ""
        ext = sh.get("externals") or {}
        out.append(_item_conteudo(sh.get("name"), sh.get("premiered"), img, img,
                                  ext.get("imdb") or "", "series",
                                  sh.get("summary"), sh.get("premiered")))
    return out

def _mescla_conteudo(principal, complemento, q=""):
    """Dedupe por título+ano (ou IMDb), completando sinopse/capa que
    faltar; título exato buscado vem primeiro, depois o mais recente."""
    import unicodedata
    def chave(it):
        t = unicodedata.normalize("NFD", it["titulo"]).encode("ascii", "ignore").decode().lower()
        return (re.sub(r"[^a-z0-9]+", " ", t).strip(), it["ano"])
    vistos, out = {}, []
    for it in list(principal) + list(complemento):
        if not it["titulo"]:
            continue
        k = chave(it)
        atual = vistos.get(k)
        if atual is None and it["imdb_id"]:
            atual = next((x for x in out if x["imdb_id"] == it["imdb_id"]), None)
        if atual is None:
            vistos[k] = it
            out.append(it)
            continue
        for campo in ("capa", "fundo", "imdb_id", "sinopse", "lancamento", "ano"):
            if not atual.get(campo) and it.get(campo):
                atual[campo] = it[campo]
        if len(it.get("sinopse") or "") > len(atual.get("sinopse") or ""):
            atual["sinopse"] = it["sinopse"]
    qn = re.sub(r"[^a-z0-9]+", " ", unicodedata.normalize("NFD", q).encode("ascii", "ignore").decode().lower()).strip()
    def ordem(it):
        t = re.sub(r"[^a-z0-9]+", " ", unicodedata.normalize("NFD", it["titulo"]).encode("ascii", "ignore").decode().lower()).strip()
        return (0 if qn and t == qn else 1, -(int(it["ano"]) if it["ano"].isdigit() else 0))
    out.sort(key=ordem)
    return out

# Lançamentos recentes conferidos manualmente (2026-12-29): entram na
# frente de /api/lancamentos e são encontráveis em /api/buscar pelo
# título em português, com capa e sinopse em português. Só fonte de
# dados; atualizar esta lista na rotina diária das 7h.
_LANCAMENTOS_RECENTES = {
    "filme": [
        {"titulo": "A Origem do Medo", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt7527682/img",
         "fundo": "https://images.metahub.space/background/medium/tt7527682/img",
         "imdb_id": "tt7527682", "tipo": "movie",
         "sinopse": "Terror pré-histórico de Andrew Cumming: há 45 mil anos, um grupo de seis humanos chega a uma terra desconhecida em busca de um novo lar e, ao cair da noite, percebe que algo monstruoso está caçando o grupo. Com Safia Oakley-Green, Chuku Modu e Kit Young.",
         "lancamento": "2026-12-29", "aliases": ["a origem do medo", "out of darkness", "the origin"]},
        {"titulo": "Mortal Kombat II", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt17490712/img",
         "fundo": "https://images.metahub.space/background/medium/tt17490712/img",
         "imdb_id": "tt17490712", "tipo": "movie",
         "sinopse": "Ação de Simon McQuoid: os campeões da Terra voltam ao torneio Mortal Kombat, agora com Johnny Cage, vivido por Karl Urban, ao lado de Liu Kang, Sonya, Jax e Kitana contra as forças de Shao Kahn. Com Adeline Rudolph, Jessica McNamee, Josh Lawson e Hiroyuki Sanada.",
         "lancamento": "2026-12-28", "aliases": ["mortal kombat ii", "mortal kombat 2"]},
        {"titulo": "Meu Encontro com Golfinhos", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt52718868/img",
         "fundo": "https://images.metahub.space/background/medium/tt52718868/img",
         "imdb_id": "tt52718868", "tipo": "movie",
         "sinopse": "Documentário da Netflix: por mais de 15 anos, a bióloga marinha Angela Ziltener mergulhou com golfinhos selvagens no Mar Vermelho, no Egito, registrando a inteligência, a comunicação e os laços de família desses animais — e as ameaças do turismo e da pesca.",
         "lancamento": "2026-12-28", "aliases": ["meu encontro com golfinhos", "dolphins my close encounters", "dolphins my close encounter"]},
        {"titulo": "Zoe, Minha Amiga Morta", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt22022784/img",
         "fundo": "https://images.metahub.space/background/medium/tt22022784/img",
         "imdb_id": "tt22022784", "tipo": "movie",
         "sinopse": "Drama com Sonequa Martin-Green e Ed Harris: Merit, veterana do Afeganistão, volta para casa tentando se reconectar com o pai afastado, enquanto a melhor amiga Zoe, morta em combate, continua aparecendo para ela com conselhos nada convencionais.",
         "lancamento": "2026-12-28", "aliases": ["zoe minha amiga morta", "my dead friend zoe"]},
        {"titulo": "Os Rivais de Amziah King", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt27706593/img",
         "fundo": "https://images.metahub.space/background/medium/tt27706593/img",
         "imdb_id": "tt27706593", "tipo": "movie",
         "sinopse": "Drama de Andrew Patterson com Matthew McConaughey: Amziah King, músico de bluegrass e apicultor no interior de Oklahoma, tenta reconstruir o vínculo com a filha adotiva que voltou de surpresa, enquanto rivais do negócio de mel ameaçam destruir tudo o que ele construiu. Com Kurt Russell e Angelina LookingGlass.",
         "lancamento": "2026-12-27", "aliases": ["os rivais de amziah king", "the rivals of amziah king"]},
        {"titulo": "A Mulher no Jardim", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt31314296/img",
         "fundo": "https://images.metahub.space/background/medium/tt31314296/img",
         "imdb_id": "tt31314296", "tipo": "movie",
         "sinopse": "Terror psicológico de Jaume Collet-Serra: Ramona, mãe devastada pelo luto, vê uma mulher misteriosa de preto surgir no jardim de casa e se aproximar cada vez mais, colocando ela e os filhos em perigo. Com Danielle Deadwyler e Okwui Okpokwasili.",
         "lancamento": "2026-12-27", "aliases": ["a mulher no jardim", "the woman in the yard"]},
        {"titulo": "Miya Biwi Raazi Ki Karange Paaji", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt34356372/img",
         "fundo": "https://images.metahub.space/background/medium/tt34356372/img",
         "imdb_id": "tt34356372", "tipo": "movie",
         "sinopse": "Comédia romântica punjabi de Harry Mehta: um casal recém-casado vive se desentendendo, e o bem-humorado Paaji entra em cena para tentar reconciliar os dois entre confusões de família. Com Yuvraaj Hans e Shehnaz Sehar.",
         "lancamento": "2026-12-27", "aliases": ["miya biwi raazi ki karange paaji"]},
        {"titulo": "The King's Trust", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37379455/img",
         "fundo": "https://images.metahub.space/background/medium/tt37379455/img",
         "imdb_id": "tt37379455", "tipo": "movie",
         "sinopse": "Documentário da Netflix com Idris Elba e o rei Charles III: os 50 anos da fundação The King's Trust, criada pelo rei em 1976 para apoiar jovens, contados também por quem foi ajudado por ela — incluindo o próprio Elba, que recebeu uma bolsa aos 16 anos.",
         "lancamento": "2026-12-26", "aliases": ["the king s trust", "the trust", "the kings trust"]},
        {"titulo": "Zona de Risco", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt19864802/img",
         "fundo": "https://images.metahub.space/background/medium/tt19864802/img",
         "imdb_id": "tt19864802", "tipo": "movie",
         "sinopse": "Ação de William Eubank: após uma emboscada nas Filipinas, o oficial Kinney fica isolado em território hostil e depende das orientações de Reaper, piloto de drone, para sair vivo em 48 horas. Com Liam Hemsworth, Russell Crowe, Luke Hemsworth e Milo Ventimiglia.",
         "lancamento": "2026-12-26", "aliases": ["zona de risco", "land of bad"]},
        {"titulo": "Missão Cruzada 2", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38958590/img",
         "fundo": "https://images.metahub.space/background/medium/tt38958590/img",
         "imdb_id": "tt38958590", "tipo": "movie",
         "sinopse": "Comédia de ação coreana: o ex-agente secreto Kang-mu, agora dono de casa, volta à ativa ao lado da esposa detetive Mi-seon para impedir uma organização criminosa de contrabandear tesouros e patrimônios culturais da Coreia. Com Hwang Jung-min e Yum Jung-ah.",
         "lancamento": "2026-12-25", "aliases": ["missao cruzada 2", "mission cross 2"]},
        {"titulo": "Frutas Proibidas", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt30691214/img",
         "fundo": "https://images.metahub.space/background/medium/tt30691214/img",
         "imdb_id": "tt30691214", "tipo": "movie",
         "sinopse": "Terror com humor ácido de Meredith Alloway: Apple lidera em segredo um culto de bruxaria com as colegas Cherry e Fig no porão da loja onde trabalham; quando a novata Pumpkin questiona as regras, a irmandade racha e cada uma enfrenta seus demônios. Com Lili Reinhart, Lola Tung e Victoria Pedretti.",
         "lancamento": "2026-12-25", "aliases": ["frutas proibidas", "forbidden fruits"]},
        {"titulo": "Tigre de Papel", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt34385689/img",
         "fundo": "https://images.metahub.space/background/medium/tt34385689/img",
         "imdb_id": "tt34385689", "tipo": "movie",
         "sinopse": "Suspense de James Gray ambientado em 1986: os irmãos Irwin, engenheiro, e Gary, ex-policial, abrem uma consultoria em busca do sonho americano e acabam na mira da máfia russa, colocando a família em perigo. Com Miles Teller, Adam Driver e Scarlett Johansson. Sessões antecipadas a partir de hoje; estreia oficial em 7 de janeiro.",
         "lancamento": "2026-12-25", "aliases": ["tigre de papel", "paper tiger"]},
        {"titulo": "GROTESQQQUE", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt35233952/img",
         "fundo": "https://images.metahub.space/background/medium/tt35233952/img",
         "imdb_id": "tt35233952", "tipo": "movie",
         "sinopse": "Filme anime antológico da CloverWorks, de Atsushi Nishigori, em três histórias: uma alienígena embaixadora em busca de amigos, garotas num jogo de batalha na Tóquio noturna e uma vampira vagando por um mundo após a extinção da humanidade.",
         "lancamento": "2026-12-25", "aliases": ["grotesqqque", "grotesque"]},
        {"titulo": "A Terra do Meu Pai", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37304295/img",
         "fundo": "https://images.metahub.space/background/medium/tt37304295/img",
         "imdb_id": "tt37304295", "tipo": "movie",
         "sinopse": "Drama de Paweł Pawlikowski, premiado em Cannes: em 1949, o escritor Thomas Mann viaja com a filha Erika por uma Alemanha devastada pela guerra, entre identidade, família, amor e culpa. Com Hanns Zischler e Sandra Hüller.",
         "lancamento": "2026-12-25", "aliases": ["a terra do meu pai", "fatherland"]},
        {"titulo": "Ida", "ano": "2013",
         "capa": "https://images.metahub.space/poster/small/tt2718492/img",
         "fundo": "https://images.metahub.space/background/medium/tt2718492/img",
         "imdb_id": "tt2718492", "tipo": "movie",
         "sinopse": "Clássico de Paweł Pawlikowski vencedor do Oscar: na Polônia de 1962, a jovem noviça Anna descobre antes dos votos que nasceu Ida, de família judia morta na guerra, e parte com a tia Wanda em busca do túmulo dos pais e da própria identidade.",
         "lancamento": "2026-12-25", "aliases": ["ida"]},
        {"titulo": "Cinco Júlias", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt33084442/img",
         "fundo": "https://images.metahub.space/background/medium/tt33084442/img",
         "imdb_id": "tt33084442", "tipo": "movie",
         "sinopse": "Comédia dramática brasileira de Matheus Souza: de madrugada, mensagens privadas vazam na internet e cinco jovens chamadas Júlia, que não se conheciam, se cruzam numa noite caótica e chuvosa no Rio de Janeiro, fugindo juntas da exposição. Com Jade Picon, Ananda, Ayomi Domenica, Sanny Feijó e Valentina Daniel.",
         "lancamento": "2026-12-24", "aliases": ["cinco julias", "five julias"]},
        {"titulo": "Heart of the Beast", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt7526136/img",
         "fundo": "https://images.metahub.space/background/medium/tt7526136/img",
         "imdb_id": "tt7526136", "tipo": "movie",
         "sinopse": "Thriller de sobrevivência de David Ayer com Brad Pitt e J.K. Simmons: após a queda do avião, o veterano das Forças Especiais James Belmont e seu cão de combate Odin lutam para sair vivos da natureza selvagem do Alasca.",
         "lancamento": "2026-12-24", "aliases": ["heart of the beast"]},
        {"titulo": "Incompletos", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38866383/img",
         "fundo": "https://images.metahub.space/background/medium/tt38866383/img",
         "imdb_id": "tt38866383", "tipo": "movie",
         "sinopse": "Comédia romântica indiana: Raghav, ex-astro do críquete em processo de divórcio, tenta reconstruir a vida treinando um time — cujo capitão é justamente o novo namorado da esposa que ele quer reconquistar. Com Imran Khan e Bhumi Pednekar.",
         "lancamento": "2026-12-24", "aliases": ["incompletos", "adhure hum adhure tum"]},
        {"titulo": "Top Gun: Maverick", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt1745960/img",
         "fundo": "https://images.metahub.space/background/medium/tt1745960/img",
         "imdb_id": "tt1745960", "tipo": "movie",
         "sinopse": "Mais de 30 anos depois, Maverick volta à escola Top Gun para treinar jovens pilotos — incluindo o filho do seu melhor amigo morto — para uma missão quase impossível. Com Tom Cruise, Miles Teller e Jennifer Connelly.",
         "lancamento": "2026-12-24", "aliases": ["top gun maverick", "top gun"]},
        {"titulo": "Victor, como Hugo", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39149806/img",
         "fundo": "https://images.metahub.space/background/medium/tt39149806/img",
         "imdb_id": "tt39149806", "tipo": "movie",
         "sinopse": "Comédia dramática francesa de Pascal Bonitzer: Robert Zucchini lota teatros interpretando Victor Hugo e vive melancólico fora do palco, até a filha que ele não viu crescer reaparecer querendo se aproximar. Com Fabrice Luchini e Chiara Mastroianni.",
         "lancamento": "2026-12-24", "aliases": ["victor como hugo", "victor comme tout le monde", "hugo"]},
        {"titulo": "Cosmic Samson", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39139918/img",
         "fundo": "https://images.metahub.space/background/medium/tt39139918/img",
         "imdb_id": "tt39139918", "tipo": "movie",
         "sinopse": "Fantasia e ação malaiala: Samson, aspirante a cineasta que trabalha como entregador, ganha superpoderes misteriosos e precisa usá-los para proteger a família de uma gangue perigosa. Com Sandeep Pradeep.",
         "lancamento": "2026-12-24", "aliases": ["cosmic samson"]},
        {"titulo": "Uma Estrela no Céu", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt33044571/img",
         "fundo": "https://images.metahub.space/background/medium/tt33044571/img",
         "imdb_id": "tt33044571", "tipo": "movie",
         "sinopse": "Drama telugu: Kalpana, jovem brilhante de uma aldeia indiana, sonha ser astronauta apesar de todas as barreiras, e o marido Krishna trabalha dobrado para financiar os estudos dela. Com Dulquer Salmaan e Satvika Veeravalli.",
         "lancamento": "2026-12-24", "aliases": ["uma estrela no ceu", "aakasamlo oka tara"]},
        {"titulo": "Gabriel Iglesias: Lone Star Fluffy", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt52569868/img",
         "fundo": "https://images.metahub.space/background/medium/tt52569868/img",
         "imdb_id": "tt52569868", "tipo": "movie",
         "sinopse": "Décimo especial de stand-up de Gabriel Iglesias: o Fluffy leva suas histórias de família e confusões da vida para o Texas, com rivalidades locais e encontros com celebridades.",
         "lancamento": "2026-12-24", "aliases": ["gabriel iglesias lone star fluffy", "lone star fluffy", "gabriel iglesias"]},
        {"titulo": "O Diabo Veste Prada", "ano": "2006",
         "capa": "https://images.metahub.space/poster/small/tt0458352/img",
         "fundo": "https://images.metahub.space/background/medium/tt0458352/img",
         "imdb_id": "tt0458352", "tipo": "movie",
         "sinopse": "Comédia com Meryl Streep e Anne Hathaway: uma jornalista recém-formada vira assistente da editora de moda mais temida de Nova York e precisa sobreviver ao trabalho dos sonhos que vira pesadelo.",
         "lancamento": "2026-12-24", "aliases": ["o diabo veste prada", "the devil wears prada"]},
        {"titulo": "A Segunda Chance do Primeiro Amor", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt46065968/img",
         "fundo": "https://images.metahub.space/background/medium/tt46065968/img",
         "imdb_id": "tt46065968", "tipo": "movie",
         "sinopse": "Comédia romântica hindi: três amigos de infância vão à reunião de 10 anos da escola decididos a reconquistar suas antigas paixões adolescentes — e descobrem que as pessoas mudaram muito.",
         "lancamento": "2026-12-23", "aliases": ["a segunda chance do primeiro amor", "pehla pyaar doosri baar"]},
        {"titulo": "Hail Mary", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt44090225/img",
         "fundo": "https://images.metahub.space/background/medium/tt44090225/img",
         "imdb_id": "tt44090225", "tipo": "movie",
         "sinopse": "Thriller policial malaiala com Kunchacko Boban: Madhu, motorista de ônibus escolar prestes a recomeçar a vida, vira o principal suspeito quando o caso de uma menina desaparecida há 23 anos é reaberto, e precisa provar sua inocência.",
         "lancamento": "2026-12-23", "aliases": ["hail mary"]},
        {"titulo": "As Novas Desventuras de Cliff Booth", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt36408401/img",
         "fundo": "https://images.metahub.space/background/medium/tt36408401/img",
         "imdb_id": "tt36408401", "tipo": "movie",
         "sinopse": "Brad Pitt volta como Cliff Booth, agora em 1977, trabalhando nos bastidores de Hollywood entre trabalhos duvidosos e velhos conhecidos. Direção de David Fincher, com roteiro de Quentin Tarantino, na continuação do universo de Era Uma Vez em... Hollywood.",
         "lancamento": "2026-12-23", "aliases": ["as novas desventuras de cliff booth", "cliff booth", "the further mis adventures of cliff booth"]},
        {"titulo": "Se Eu Fosse Você 3", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt2216550/img",
         "fundo": "https://images.metahub.space/background/medium/tt2216550/img",
         "imdb_id": "tt2216550", "tipo": "movie",
         "sinopse": "Tony Ramos e Glória Pires voltam como Cláudio e Helena: anos depois das trocas de corpo, o casal encara uma nova fase da vida e da família, com Cleo Pires e Rafael Infante, e a confusão de sempre quando um tenta viver a rotina do outro.",
         "lancamento": "2026-12-23", "aliases": ["se eu fosse voce 3", "se eu fosse voce"]},
        {"titulo": "Amigas Sem Filtro", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt33305867/img",
         "fundo": "https://images.metahub.space/background/medium/tt33305867/img",
         "imdb_id": "tt33305867", "tipo": "movie",
         "sinopse": "Três amigas planejam um fim de semana relaxante num spa de luxo, mas a chegada inesperada de Mel, impulsiva e sem filtro, transforma o descanso em uma sequência de confusões. Com Leslie Mann, Michelle Buteau, Anna Faris e Isla Fisher.",
         "lancamento": "2026-12-23", "aliases": ["amigas sem filtro", "spa weekend"]},
        {"titulo": "Dando o Troco", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37989803/img",
         "fundo": "https://images.metahub.space/background/medium/tt37989803/img",
         "imdb_id": "tt37989803", "tipo": "movie",
         "sinopse": "Comédia romântica polonesa: Agata, de 28 anos, perde o emprego e descobre que o homem que ama é casado. A esposa dele, Helena, propõe uma aliança inesperada, e as duas se unem para dar o troco e recomeçar.",
         "lancamento": "2026-12-23", "aliases": ["dando o troco", "zemsta", "revenge"]},
        {"titulo": "A Última Ceia", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt32461003/img",
         "fundo": "https://images.metahub.space/background/medium/tt32461003/img",
         "imdb_id": "tt32461003", "tipo": "movie",
         "sinopse": "Drama histórico e bíblico de Mauro Borrelli: nos dias que antecedem a crucificação, Jesus reúne os discípulos para a última ceia, enquanto Pedro, Judas e os demais enfrentam fé, medo e traição. Com Jamie Ward, James Oliver Wheatley e Robert Knepper.",
         "lancamento": "2026-12-23", "aliases": ["a ultima ceia", "the last supper"]},
        {"titulo": "Return to Santa", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt46076498/img",
         "fundo": "https://images.metahub.space/background/medium/tt46076498/img",
         "imdb_id": "tt46076498", "tipo": "movie",
         "sinopse": "Comédia romântica natalina: o Papai Noel encontra uma carta antiga de Jake e decide realizar, na vida adulta dele, os desejos que ele fez quando criança. A confusão reaproxima Jake de Julie. Com Paul Campbell e Rachel Boston.",
         "lancamento": "2026-12-23", "aliases": ["return to santa"]},
        {"titulo": "A Season of Promise", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt46075510/img",
         "fundo": "https://images.metahub.space/background/medium/tt46075510/img",
         "imdb_id": "tt46075510", "tipo": "movie",
         "sinopse": "Romance natalino: as irmãs afastadas Heidi e Sophie se reúnem quando o pai enfrenta um problema de saúde e tentam ajudá-lo a encontrar um novo amor, redescobrindo a família no caminho. Com Brooke D'Orsay, Ali Liebert e James Denton.",
         "lancamento": "2026-12-23", "aliases": ["a season of promise", "a season of promises"]},
        {"titulo": "Jornada para Belém", "ano": "2023",
         "capa": "https://images.metahub.space/poster/small/tt13848804/img",
         "fundo": "https://images.metahub.space/background/medium/tt13848804/img",
         "imdb_id": "tt13848804", "tipo": "movie",
         "sinopse": "Musical sobre o nascimento de Jesus: Maria e José viajam até Belém enfrentando dúvidas, um rei obcecado e muita música, numa releitura leve e emocionante da história do primeiro Natal.",
         "lancamento": "2026-12-23", "aliases": ["jornada para belem", "journey to bethlehem"]},
        {"titulo": "Conclave", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt20215234/img",
         "fundo": "https://images.metahub.space/background/medium/tt20215234/img",
         "imdb_id": "tt20215234", "tipo": "movie",
         "sinopse": "Suspense de Edward Berger: com a morte do papa, o cardeal Lawrence conduz a eleição do novo pontífice e descobre segredos que podem abalar a Igreja. Com Ralph Fiennes, Stanley Tucci, John Lithgow e Isabella Rossellini.",
         "lancamento": "2026-12-22", "aliases": ["conclave"]},
        {"titulo": "Marcha das Onças", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37042061/img",
         "fundo": "https://images.metahub.space/background/medium/tt37042061/img",
         "imdb_id": "tt37042061", "tipo": "movie",
         "sinopse": "Documentário brasileiro narrado por Fernanda Torres, dirigido por Lawrence Wahba: no Pantanal, na região do Encontro das Águas, uma família de onças-pintadas protege seu território há gerações. A matriarca Patrícia apresenta os netos Marcela e Rio, do nascimento à vida adulta, em cinco anos de filmagem.",
         "lancamento": "2026-12-22", "aliases": ["marcha das oncas", "march of the jaguars"]},
        {"titulo": "Protocolo de Extermínio", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt32268691/img",
         "fundo": "https://images.metahub.space/background/medium/tt32268691/img",
         "imdb_id": "tt32268691", "tipo": "movie",
         "sinopse": "Thriller de ação de Adam Wingard com Adria Arjona: Celeste, veterana do Exército e atiradora de elite, vive com a filha num parque de trailers no deserto até supersoldados geneticamente modificados escaparem de uma instalação secreta e colocarem as duas na mira. Com Dan Stevens, Rebecca Hall e Alex Pereira.",
         "lancamento": "2026-12-22", "aliases": ["protocolo de exterminio", "onslaught"]},
        {"titulo": "Oz Pearlman: Magic of the Mind", "ano": "2026",
         "capa": "https://i.ytimg.com/vi/ck3tVfxhQSE/maxresdefault.jpg",
         "fundo": "https://i.ytimg.com/vi/ck3tVfxhQSE/maxresdefault.jpg",
         "imdb_id": "tt42003594", "tipo": "movie",
         "sinopse": "Especial interativo do mentalista Oz Pearlman: no palco do Brooklyn Paramount, em Nova York, ele apresenta números de leitura de pensamento e ilusionismo com a plateia do teatro e também com quem assiste de casa, misturando magia e comédia.",
         "lancamento": "2026-12-22", "aliases": ["oz pearlman magic of the mind", "oz pearlman", "magic of the mind"]},
        {"titulo": "A Grande Aposta", "ano": "2015",
         "capa": "https://images.metahub.space/poster/small/tt1596363/img",
         "fundo": "https://images.metahub.space/background/medium/tt1596363/img",
         "imdb_id": "tt1596363", "tipo": "movie",
         "sinopse": "Drama de Adam McKay com Christian Bale, Steve Carell, Ryan Gosling e Brad Pitt: um grupo de investidores percebe a fragilidade do mercado imobiliário americano e aposta contra o sistema antes da crise financeira de 2008.",
         "lancamento": "2026-12-22", "aliases": ["a grande aposta", "the big short"]},
        {"titulo": "Um Dia, Um Gato", "ano": "1963",
         "capa": "https://images.metahub.space/poster/small/tt0056844/img",
         "fundo": "https://images.metahub.space/background/medium/tt0056844/img",
         "imdb_id": "tt0056844", "tipo": "movie",
         "sinopse": "Clássico tchecoslovaco de Vojtěch Jasný, premiado em Cannes: um gato de óculos chega a uma cidadezinha e, quando tira o acessório, as pessoas mudam de cor e revelam sentimentos e intenções que tentavam esconder.",
         "lancamento": "2026-12-22", "aliases": ["um dia um gato", "the cassandra cat", "when the cat comes", "az prijde kocour"]},
        {"titulo": "The Beach Boys", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt31922530/img",
         "fundo": "https://images.metahub.space/background/medium/tt31922530/img",
         "imdb_id": "tt31922530", "tipo": "movie",
         "sinopse": "Documentário sobre os Beach Boys: a formação da banda californiana, as harmonias vocais que marcaram gerações e a trajetória do grupo, com entrevistas e imagens de arquivo.",
         "lancamento": "2026-12-21", "aliases": ["the beach boys"]},
        {"titulo": "Alien: Romulus", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt18412256/img",
         "fundo": "https://images.metahub.space/background/medium/tt18412256/img",
         "imdb_id": "tt18412256", "tipo": "movie",
         "sinopse": "Um grupo de jovens colonizadores explora uma estação espacial abandonada em busca de uma saída do planeta onde vivem, mas encontra uma criatura mortal e precisa lutar para sobreviver. Ficção científica e terror de Fede Álvarez, com Cailee Spaeny.",
         "lancamento": "2026-12-21", "aliases": ["alien romulus"]},
        {"titulo": "Untold: A Virada dos Giants", "ano": "2026",
         "capa": "https://cms.mobznews.com.br/wp-content/uploads/2026/12/untold-virada-dos-giants-netflix-capa.jpg",
         "fundo": "https://cms.mobznews.com.br/wp-content/uploads/2026/12/untold-virada-dos-giants-netflix-capa.jpg",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Documentário esportivo sobre a maior zebra da história do Super Bowl: a vitória do New York Giants sobre o invicto New England Patriots no Super Bowl XLII, contada por quem viveu aquela final dos dois lados, como Eli Manning, Michael Strahan, Tom Brady e Tom Coughlin.",
         "lancamento": "2026-12-21", "aliases": ["untold one giant upset", "untold a virada dos giants", "a virada dos giants"]},
        {"titulo": "O Quarto Rei Mago", "ano": "2026",
         "capa": "https://i.ytimg.com/vi/rd7RpcyW72A/maxresdefault.jpg",
         "fundo": "https://i.ytimg.com/vi/rd7RpcyW72A/maxresdefault.jpg",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Animação brasileira de Natal: Artaban, o quarto rei mago, vende tudo o que tem e separa três joias para presentear o Menino Jesus, mas perde o encontro com os outros três e passa 33 anos em uma jornada de busca, ajudando quem encontra pelo caminho.",
         "lancamento": "2026-12-20", "aliases": ["o quarto rei mago", "the fourth wise man"]},
        {"titulo": "Pai a Gente Só Tem Um 4", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt29871729/img",
         "fundo": "https://images.metahub.space/background/medium/tt29871729/img",
         "imdb_id": "tt29871729", "tipo": "movie",
         "sinopse": "Comédia espanhola de Santiago Segura: no dia em que Sara faz 18 anos, ela anuncia o noivado e aceita o pedido na hora. Javier e Marisa tentam impedir o casamento enquanto a casa cheia vira uma confusão ainda maior.",
         "lancamento": "2026-12-20", "aliases": ["padre no hay mas que uno 4", "pai a gente so tem um 4", "father there is only one 4"]},
        {"titulo": "Você Acredita em Lobisomens?", "ano": "2026",
         "capa": "https://curitibanize.com.br/media/2026/12/cinema-voce-acredita-em-lobisomens.webp",
         "fundo": "https://curitibanize.com.br/media/2026/12/cinema-voce-acredita-em-lobisomens.webp",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Terror, comédia e documentário brasileiro de Gustavo Henrique Garcia: uma equipe de investigadores, entre curiosidade e ceticismo, tenta descobrir a verdade por trás das lendas de lobisomem que assombram a cidadezinha deles.",
         "lancamento": "2026-12-20", "aliases": ["voce acredita em lobisomens"]},
        {"titulo": "Coração Valente", "ano": "1995",
         "capa": "https://images.metahub.space/poster/small/tt0112573/img",
         "fundo": "https://images.metahub.space/background/medium/tt0112573/img",
         "imdb_id": "tt0112573", "tipo": "movie",
         "sinopse": "Épico de Mel Gibson: depois de uma tragédia pessoal, William Wallace lidera a resistência escocesa contra a dominação inglesa e vira símbolo da luta pela liberdade da Escócia.",
         "lancamento": "2026-12-20", "aliases": ["braveheart", "coracao valente"]},
        {"titulo": "Sociedade dos Poetas Mortos", "ano": "1989",
         "capa": "https://images.metahub.space/poster/small/tt0097165/img",
         "fundo": "https://images.metahub.space/background/medium/tt0097165/img",
         "imdb_id": "tt0097165", "tipo": "movie",
         "sinopse": "Drama com Robin Williams: um professor de literatura inspira os alunos de uma escola rígida e tradicional a pensar por conta própria, aproveitar o dia e enxergar a vida de outro jeito.",
         "lancamento": "2026-12-20", "aliases": ["dead poets society", "sociedade dos poetas mortos", "o clube dos poetas mortos"]},
        {"titulo": "Alvin e os Esquilos", "ano": "2007",
         "capa": "https://images.metahub.space/poster/small/tt0952640/img",
         "fundo": "https://images.metahub.space/background/medium/tt0952640/img",
         "imdb_id": "tt0952640", "tipo": "movie",
         "sinopse": "Três esquilos cantores, Alvin, Simon e Theodore, entram na vida de um compositor em crise e viram uma sensação musical, com muita bagunça pelo caminho.",
         "lancamento": "2026-12-19", "aliases": ["alvin and the chipmunks", "alvin e os esquilos"]},
        {"titulo": "Alvin e os Esquilos 2", "ano": "2009",
         "capa": "https://images.metahub.space/poster/small/tt1231580/img",
         "fundo": "https://images.metahub.space/background/medium/tt1231580/img",
         "imdb_id": "tt1231580", "tipo": "movie",
         "sinopse": "Alvin, Simon e Theodore vão para a escola, tentam se enturmar e conhecem as Esquiletes, trio rival que promete roubar a cena.",
         "lancamento": "2026-12-19", "aliases": ["alvin and the chipmunks the squeakquel", "alvin e os esquilos 2"]},
        {"titulo": "Alvin e os Esquilos 3", "ano": "2011",
         "capa": "https://images.metahub.space/poster/small/tt1615918/img",
         "fundo": "https://images.metahub.space/background/medium/tt1615918/img",
         "imdb_id": "tt1615918", "tipo": "movie",
         "sinopse": "Um cruzeiro de férias termina em naufrágio e os esquilos, as Esquiletes e Dave precisam sobreviver numa ilha aparentemente deserta.",
         "lancamento": "2026-12-19", "aliases": ["alvin and the chipmunks chipwrecked", "alvin e os esquilos 3"]},
        {"titulo": "Alvin e os Esquilos: Na Estrada", "ano": "2015",
         "capa": "https://images.metahub.space/poster/small/tt2974918/img",
         "fundo": "https://images.metahub.space/background/medium/tt2974918/img",
         "imdb_id": "tt2974918", "tipo": "movie",
         "sinopse": "Os esquilos atravessam o país numa viagem cheia de confusão para impedir um pedido de casamento que, para eles, pode separar a família.",
         "lancamento": "2026-12-19", "aliases": ["alvin and the chipmunks the road chip", "alvin e os esquilos na estrada"]},
        {"titulo": "Um Natal Quase Perfeito", "ano": "2016",
         "capa": "https://images.metahub.space/poster/small/tt4649416/img",
         "fundo": "https://images.metahub.space/background/medium/tt4649416/img",
         "imdb_id": "tt4649416", "tipo": "movie",
         "sinopse": "Comédia com Danny Glover e Gabrielle Union: um viúvo reúne os quatro filhos adultos em casa para o primeiro Natal sem a mãe, e a convivência forçada mistura luto, brigas antigas e muito humor.",
         "lancamento": "2026-12-19", "aliases": ["almost christmas", "um natal quase perfeito"]},
        {"titulo": "Operação Natal", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt14948432/img",
         "fundo": "https://images.metahub.space/background/medium/tt14948432/img",
         "imdb_id": "tt14948432", "tipo": "movie",
         "sinopse": "Ação e comédia natalina com Dwayne Johnson e Chris Evans: o Papai Noel é sequestrado no Polo Norte e o comandante da segurança do Natal precisa se aliar a um caçador de recompensas para resgatá-lo e salvar a festa.",
         "lancamento": "2026-12-19", "aliases": ["red one", "operacao natal"]},
        {"titulo": "Ida Red", "ano": "2021",
         "capa": "https://images.metahub.space/poster/small/tt11388416/img",
         "fundo": "https://images.metahub.space/background/medium/tt11388416/img",
         "imdb_id": "tt11388416", "tipo": "movie",
         "sinopse": "Suspense policial: Ida, matriarca de uma família criminosa de Oklahoma, comanda os negócios de dentro da prisão mesmo com poucos meses de vida, enquanto o filho e o irmão planejam um último golpe.",
         "lancamento": "2026-12-19", "aliases": ["ida red"]},
        {"titulo": "Legado de Mentiras", "ano": "2020",
         "capa": "https://images.metahub.space/poster/small/tt6834916/img",
         "fundo": "https://images.metahub.space/background/medium/tt6834916/img",
         "imdb_id": "tt6834916", "tipo": "movie",
         "sinopse": "Um ex-espião britânico, marcado por uma missão que deu errado na Ucrânia, é chamado de volta à ação quando uma jornalista pede ajuda para expor segredos que podem custar a vida dos dois.",
         "lancamento": "2026-12-19", "aliases": ["legacy of lies", "legado de mentiras"]},
        {"titulo": "Armageddon", "ano": "1998",
         "capa": "https://images.metahub.space/poster/small/tt0120591/img",
         "fundo": "https://images.metahub.space/background/medium/tt0120591/img",
         "imdb_id": "tt0120591", "tipo": "movie",
         "sinopse": "Clássico de ação: um asteroide do tamanho do Texas vem em rota de colisão com a Terra e uma equipe de perfuradores de petróleo é enviada ao espaço para destruí-lo antes do impacto.",
         "lancamento": "2026-12-19", "aliases": ["armageddon", "armagedom"]},
        {"titulo": "Cisne Negro", "ano": "2010",
         "capa": "https://images.metahub.space/poster/small/tt0947798/img",
         "fundo": "https://images.metahub.space/background/medium/tt0947798/img",
         "imdb_id": "tt0947798", "tipo": "movie",
         "sinopse": "Thriller psicológico de Darren Aronofsky com Natalie Portman: uma bailarina perfeccionista conquista o papel principal de O Lago dos Cisnes e mergulha numa obsessão que mistura palco, rivalidade e delírio.",
         "lancamento": "2026-12-19", "aliases": ["black swan", "cisne negro"]},
        {"titulo": "Extermínio 2", "ano": "2007",
         "capa": "https://images.metahub.space/poster/small/tt0463854/img",
         "fundo": "https://images.metahub.space/background/medium/tt0463854/img",
         "imdb_id": "tt0463854", "tipo": "movie",
         "sinopse": "28 semanas depois do surto do vírus da raiva, Londres começa a ser repovoada sob vigilância militar, até um reencontro familiar reacender a infecção e espalhar o caos de novo.",
         "lancamento": "2026-12-19", "aliases": ["28 weeks later", "28 semanas depois", "exterminio 2"]},
        {"titulo": "Âmbar: O Valor de Lembrar", "ano": "2026",
         "capa": "https://curitibanize.com.br/media/2026/12/cinema-ambar-o-valor-de-lembrar.webp",
         "fundo": "https://curitibanize.com.br/media/2026/12/cinema-ambar-o-valor-de-lembrar.webp",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Documentário brasileiro de Nicolas Koyama: durante a produção de um documentário, a equipe investiga como fotos e vídeos moldam as lembranças e se tornam suportes da memória afetiva e da identidade.",
         "lancamento": "2026-12-19", "aliases": ["ambar o valor de lembrar", "ambar"]},
        {"titulo": "Numa Tarde como Essa", "ano": "2026",
         "capa": "https://curitibanize.com.br/media/2026/12/cinema-numa-tarde-como-essa.webp",
         "fundo": "https://curitibanize.com.br/media/2026/12/cinema-numa-tarde-como-essa.webp",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Curta brasileiro de drama, romance e comédia: num fim de tarde, uma mulher recebe uma visita inesperada que desencadeia uma série de acontecimentos e muda o rumo do dia.",
         "lancamento": "2026-12-18", "aliases": ["numa tarde como essa"]},
        {"titulo": "Ray Gunn", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt18270542/img",
         "fundo": "https://images.metahub.space/background/medium/tt18270542/img",
         "imdb_id": "tt18270542", "tipo": "movie",
         "sinopse": "Animação de Brad Bird ambientada em Metropia, cidade retrofuturista onde humanos e alienígenas convivem. O detetive Raymond Gunn investiga um assassinato e descobre segredos ligados à estrela Venus Nova.",
         "lancamento": "2026-12-18", "aliases": ["ray gunn"]},
        {"titulo": "Resident Evil", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt35538033/img",
         "fundo": "https://images.metahub.space/background/medium/tt35538033/img",
         "imdb_id": "tt35538033", "tipo": "movie",
         "sinopse": "No novo filme de Zach Cregger, Bryan trabalha entregando suprimentos médicos e tenta concluir uma entrega em Raccoon City justamente quando o surto viral começa a tomar conta da cidade.",
         "lancamento": "2026-12-18", "aliases": ["resident evil"]},
        {"titulo": "The Chosen: Os Três Reis", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt51000136/img",
         "fundo": "https://images.metahub.space/background/medium/tt51000136/img",
         "imdb_id": "tt51000136", "tipo": "movie",
         "sinopse": "Especial de Natal que encerra a trilogia natalina de The Chosen: três reis do Oriente seguem a luz e a profecia até Belém para encontrar Maria, José e o menino Jesus, enfrentando a ameaça de Herodes pelo caminho.",
         "lancamento": "2026-12-18", "aliases": ["the chosen the three kings", "the chosen os tres reis", "os tres reis"]},
        {"titulo": "Felicidades", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39379537/img",
         "fundo": "https://images.metahub.space/background/medium/tt39379537/img",
         "imdb_id": "tt39379537", "tipo": "movie",
         "sinopse": "Comédia argentina: uma festa de aniversário pensada para salvar um casamento sai do controle quando convidados inesperados aparecem e um adivinho começa a revelar segredos de todo mundo.",
         "lancamento": "2026-12-18", "aliases": ["crappy birthday to you", "felicidades"]},
        {"titulo": "Três Horas Para Viver", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt31349844/img",
         "fundo": "https://images.metahub.space/background/medium/tt31349844/img",
         "imdb_id": "tt31349844", "tipo": "movie",
         "sinopse": "Hank Malone tem menos de três horas para transportar um fígado que pode salvar uma menina de 7 anos, enquanto criminosos interessados no órgão tentam interceptá-lo a qualquer custo.",
         "lancamento": "2026-12-18", "aliases": ["runner", "tres horas para viver"]},
        {"titulo": "Quando o Mundo Para", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt52718300/img",
         "fundo": "https://images.metahub.space/background/medium/tt52718300/img",
         "imdb_id": "tt52718300", "tipo": "movie",
         "sinopse": "Documentário sobre a Copa do Mundo de 2026 e o impacto do torneio dentro e fora dos gramados, com grandes nomes do futebol e histórias de quem viveu o Mundial de perto.",
         "lancamento": "2026-12-18", "aliases": ["when the world stands still", "quando o mundo para"]},
        {"titulo": "Duas Estações, Dois Desconhecidos", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt37538491/img",
         "fundo": "https://images.metahub.space/background/medium/tt37538491/img",
         "imdb_id": "tt37538491", "tipo": "movie",
         "sinopse": "Drama japonês de Sho Miyake em duas estações: um encontro de verão à beira-mar e, no inverno, uma roteirista numa vila nevada conhece o dono de uma pousada. Conversas simples mudam o olhar dos dois sobre a própria vida.",
         "lancamento": "2026-12-18", "aliases": ["two seasons two strangers", "duas estacoes dois desconhecidos"]},
        {"titulo": "O Peso da Vitória", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt26697087/img",
         "fundo": "https://images.metahub.space/background/medium/tt26697087/img",
         "imdb_id": "tt26697087", "tipo": "movie",
         "sinopse": "Um boxeador aposentado recebe a chance inesperada de lutar pelo título em Las Vegas, mas precisa perder cerca de 14 quilos em poucos dias. O processo extremo vira um drama físico e psicológico.",
         "lancamento": "2026-12-18", "aliases": ["the cut", "o peso da vitoria"]},
        {"titulo": "Kashpirovsky: Hipnose de uma Nação", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt33399671/img",
         "fundo": "https://images.metahub.space/background/medium/tt33399671/img",
         "imdb_id": "tt33399671", "tipo": "movie",
         "sinopse": "Documentário sobre Anatoly Kashpirovsky, psiquiatra e hipnotizador que virou fenômeno de massa na TV soviética no fim dos anos 1980, reunindo multidões diante da tela.",
         "lancamento": "2026-12-18", "aliases": ["kashpirovsky hipnose de uma nacao", "kashpirovsky"]},
        {"titulo": "Sibyl", "ano": "2019",
         "capa": "https://images.metahub.space/poster/small/tt9173264/img",
         "fundo": "https://images.metahub.space/background/medium/tt9173264/img",
         "imdb_id": "tt9173264", "tipo": "movie",
         "sinopse": "Uma psicoterapeuta que quer voltar a escrever usa a vida turbulenta da paciente atriz Margot como inspiração para um romance, até a fronteira entre observação, ficção e realidade começar a desaparecer.",
         "lancamento": "2026-12-18", "aliases": ["sibyl"]},
        {"titulo": "Evangelion: 1.11 Você (Não) Está Sozinho", "ano": "2007",
         "capa": "https://images.metahub.space/poster/small/tt0923811/img",
         "fundo": "https://images.metahub.space/background/medium/tt0923811/img",
         "imdb_id": "tt0923811", "tipo": "movie",
         "sinopse": "Shinji Ikari é chamado pelo pai para pilotar o EVA-01 contra os Anjos, criaturas que ameaçam a humanidade. Primeiro filme da tetralogia Rebuild de Evangelion.",
         "lancamento": "2026-12-18", "aliases": ["evangelion 1.11", "evangelion voce nao esta sozinho", "you are not alone"]},
        {"titulo": "Evangelion: 2.22 Você (Não) Pode Avançar", "ano": "2009",
         "capa": "https://images.metahub.space/poster/small/tt0860906/img",
         "fundo": "https://images.metahub.space/background/medium/tt0860906/img",
         "imdb_id": "tt0860906", "tipo": "movie",
         "sinopse": "Novos pilotos, batalhas ainda maiores e escolhas que levam a história de Evangelion para rumos diferentes da série clássica. Segundo filme da tetralogia Rebuild.",
         "lancamento": "2026-12-18", "aliases": ["evangelion 2.22", "evangelion voce nao pode avancar", "you can not advance"]},
        {"titulo": "Evangelion: 3.33 Você (Não) Pode Refazer", "ano": "2012",
         "capa": "https://images.metahub.space/poster/small/tt0860907/img",
         "fundo": "https://images.metahub.space/background/medium/tt0860907/img",
         "imdb_id": "tt0860907", "tipo": "movie",
         "sinopse": "Depois de um salto no tempo, Shinji desperta num mundo transformado pelas consequências do Terceiro Impacto e precisa encarar o que aconteceu com todos ao seu redor.",
         "lancamento": "2026-12-18", "aliases": ["evangelion 3.33", "evangelion voce nao pode refazer", "you can not redo"]},
        {"titulo": "Evangelion: 3.0+1.01 A Esperança", "ano": "2021",
         "capa": "https://images.metahub.space/poster/small/tt2458948/img",
         "fundo": "https://images.metahub.space/background/medium/tt2458948/img",
         "imdb_id": "tt2458948", "tipo": "movie",
         "sinopse": "Capítulo final da saga Rebuild: Shinji e os pilotos enfrentam a NERV e o plano da Instrumentalidade numa batalha decisiva pelo futuro da humanidade.",
         "lancamento": "2026-12-18", "aliases": ["evangelion 3.0+1.01", "evangelion a esperanca", "thrice upon a time"]},
        {"titulo": "Kung Fu Panda", "ano": "2008",
         "capa": "https://images.metahub.space/poster/small/tt0441773/img",
         "fundo": "https://images.metahub.space/background/medium/tt0441773/img",
         "imdb_id": "tt0441773", "tipo": "movie",
         "sinopse": "Po, um panda atrapalhado e fã de kung fu, é escolhido como o lendário Dragão Guerreiro e precisa treinar às pressas para enfrentar o vilão Tai Lung.",
         "lancamento": "2026-12-18", "aliases": ["kung fu panda"]},
        {"titulo": "Kung Fu Panda 2", "ano": "2011",
         "capa": "https://images.metahub.space/poster/small/tt1302011/img",
         "fundo": "https://images.metahub.space/background/medium/tt1302011/img",
         "imdb_id": "tt1302011", "tipo": "movie",
         "sinopse": "Po e os Cinco Furiosos enfrentam Lorde Shen, um pavão ambicioso com uma arma capaz de acabar com o kung fu, enquanto Po descobre a verdade sobre o próprio passado.",
         "lancamento": "2026-12-18", "aliases": ["kung fu panda 2"]},
        {"titulo": "Kung Fu Panda 3", "ano": "2016",
         "capa": "https://images.metahub.space/poster/small/tt2267968/img",
         "fundo": "https://images.metahub.space/background/medium/tt2267968/img",
         "imdb_id": "tt2267968", "tipo": "movie",
         "sinopse": "Po reencontra o pai biológico, conhece uma vila secreta de pandas e precisa treinar todo mundo para enfrentar Kai, um vilão poderoso vindo do mundo espiritual.",
         "lancamento": "2026-12-18", "aliases": ["kung fu panda 3"]},
        {"titulo": "No Quiero Volver a Casa", "ano": "2000",
         "capa": "https://image.tmdb.org/t/p/original/xbaT7mKb2IFnfWU4aLEtafFeEVM.jpg",
         "fundo": "https://image.tmdb.org/t/p/original/xbaT7mKb2IFnfWU4aLEtafFeEVM.jpg",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Em Buenos Aires, Susana tenta ajudar o namorado Rubén apresentando-o a um empresário que é seu cliente. O encontro aproxima duas famílias de origens muito diferentes, cujas vidas acabam marcadas por uma tragédia.",
         "lancamento": "2026-12-18", "aliases": ["no quiero volver a casa", "i wont go back home", "nao quero voltar para casa"]},
        {"titulo": "Malu Tatu", "ano": "2026",
         "capa": "https://www.jwave.com.br/wp-content/uploads/2026/12/Malu-Tatu-2-608x900.jpg",
         "fundo": "https://www.jwave.com.br/wp-content/uploads/2026/12/Malu-Tatu-2-608x900.jpg",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Animação brasileira: Malu, uma tatu-mulita que sonha ser construtora, desafia as regras para levar água à Toca dos Tatus durante a seca no Cerrado, enfrentando o caçador Tocaia pelo caminho.",
         "lancamento": "2026-12-17", "aliases": ["malu tatu"]},
        {"titulo": "8 Segundos: O Desafio", "ano": "2026",
         "capa": "https://www.einerd.com/wp-content/uploads/2025/11/8-segundos-1.jpg",
         "fundo": "https://www.einerd.com/wp-content/uploads/2025/11/8-segundos-1.jpg",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Helena, médica em Barretos e filha de fazendeiro, treina montaria escondida do pai para realizar o sonho de se tornar peoa e competir nas arenas de rodeio.",
         "lancamento": "2026-12-17", "aliases": ["8 segundos o desafio", "8 segundos"]},
        {"titulo": "Filhas da Noite", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt33428316/img",
         "fundo": "https://images.metahub.space/background/medium/tt33428316/img",
         "imdb_id": "tt33428316", "tipo": "movie",
         "sinopse": "Documentário com seis artistas veteranas trans e travestis da noite pernambucana, que revisitam suas trajetórias, amores, desafios e décadas de resistência nos palcos.",
         "lancamento": "2026-12-17", "aliases": ["filhas da noite"]},
        {"titulo": "Intervenção", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt32881460/img",
         "fundo": "https://images.metahub.space/background/medium/tt32881460/img",
         "imdb_id": "tt32881460", "tipo": "movie",
         "sinopse": "Documentário que acompanha por quatro anos moradores de comunidades da zona oeste de São Paulo na luta por moradia e pelo direito de permanecer no próprio território.",
         "lancamento": "2026-12-17", "aliases": ["intervencao"]},
        {"titulo": "Duna: Parte Três", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt31378509/img",
         "fundo": "https://images.metahub.space/background/medium/tt31378509/img",
         "imdb_id": "tt31378509", "tipo": "movie",
         "sinopse": "Quase duas décadas depois de assumir o Império, Paul Atreides enfrenta as consequências do poder, da guerra santa feita em seu nome e das escolhas que podem destruir quem ele ama. Conclusão da trilogia de Denis Villeneuve, baseada em Messias de Duna.",
         "lancamento": "2026-12-17", "aliases": ["dune part three", "duna parte tres", "duna 3"]},
        {"titulo": "Covarde", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39328391/img",
         "fundo": "https://images.metahub.space/background/medium/tt39328391/img",
         "imdb_id": "tt39328391", "tipo": "movie",
         "sinopse": "Drama e romance sobre coragem, medo e as escolhas que a gente evita: uma história íntima de amor e enfrentamento, para quem quer trocar os universos expandidos por emoção de perto.",
         "lancamento": "2026-12-17", "aliases": ["coward", "covarde"]},
        {"titulo": "Roubo Pelos Mares", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38354266/img",
         "fundo": "https://images.metahub.space/background/medium/tt38354266/img",
         "imdb_id": "tt38354266", "tipo": "movie",
         "sinopse": "Encurralada e em fuga, a mestra ladra Neha é chantageada por inimigos para executar um roubo impossível num cruzeiro de luxo: uma coroa real. Ankit, seu ex-parceiro, volta ao caminho dela no meio do golpe.",
         "lancamento": "2026-12-17", "aliases": ["chor nikal ke bhaga 2", "roubo pelos mares"]},
        {"titulo": "Kung Fu", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt32080771/img",
         "fundo": "https://images.metahub.space/background/medium/tt32080771/img",
         "imdb_id": "tt32080771", "tipo": "movie",
         "sinopse": "Ação e artes marciais: um lutador de kung fu precisa usar tudo o que aprendeu para enfrentar inimigos poderosos e proteger quem ama, em lutas coreografadas do começo ao fim.",
         "lancamento": "2026-12-17", "aliases": ["kung fu"]},
        {"titulo": "Vingadores: Doutor Destino", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt21357150/img",
         "fundo": "https://images.metahub.space/background/medium/tt21357150/img",
         "imdb_id": "tt21357150", "tipo": "movie",
         "sinopse": "Heróis de três universos entram em rota de colisão: Vingadores, wakandanos, Quarteto Fantástico e X-Men enfrentam Victor von Doom, o Doutor Destino, numa ameaça que pode extinguir realidades inteiras.",
         "lancamento": "2026-12-16", "aliases": ["avengers doomsday", "vingadores doutor destino"]},
        {"titulo": "Os Crentes", "ano": "2026",
         "capa": "https://images.metahub.space/poster/medium/tt51547785/img",
         "fundo": "https://images.metahub.space/background/medium/tt51547785/img",
         "imdb_id": "tt51547785", "tipo": "movie",
         "sinopse": "Especial brasileiro de comédia: Rebeca e Beto acabam de se mudar e planejam uma noite romântica na casa nova, mas ele marca a primeira reunião da célula da igreja para a mesma noite, sem avisar. Começa a confusão.",
         "lancamento": "2026-12-16", "aliases": ["the faithful gathering", "os crentes"]},
        {"titulo": "Uma Pitada de Açúcar", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38884617/img",
         "fundo": "https://images.metahub.space/background/medium/tt38884617/img",
         "imdb_id": "tt38884617", "tipo": "movie",
         "sinopse": "Drama com Taraji P. Henson inspirado na história real de Lenore Lindsey: a dona de uma confeitaria em Chicago faz uma descoberta surpreendente sobre um cliente fiel e passa a curar antigas feridas e recuperar o tempo perdido.",
         "lancamento": "2026-12-16", "aliases": ["give me some sugah", "uma pitada de acucar"]},
        {"titulo": "Outro Fiasco de Férias", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt45862036/img",
         "fundo": "https://images.metahub.space/background/medium/tt45862036/img",
         "imdb_id": "tt45862036", "tipo": "movie",
         "sinopse": "Comédia sul-africana: ao ver o novo parceiro da ex-mulher conquistando seus filhos, Joseph leva a esposa grávida num plano caótico para invadir as férias da família e atrapalhar tudo.",
         "lancamento": "2026-12-16", "aliases": ["another disaster holiday", "outro fiasco de ferias"]},
        {"titulo": "Confissões de um Xamã", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt44632295/img",
         "fundo": "https://images.metahub.space/background/medium/tt44632295/img",
         "imdb_id": "tt44632295", "tipo": "movie",
         "sinopse": "Um xamã abre o coração e revela os segredos, os rituais e as contradições da própria vida, numa jornada de confissões que mistura espiritualidade, passado e redenção.",
         "lancamento": "2026-12-16", "aliases": ["confessions of a shaman", "confissoes de um xama"]},
        {"titulo": "Um Envolvimento Fatal: A História de Pamela Smart", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt51547873/img",
         "fundo": "https://images.metahub.space/background/medium/tt51547873/img",
         "imdb_id": "tt51547873", "tipo": "movie",
         "sinopse": "Documentário sobre o caso Pamela Smart: o assassinato do marido, o envolvimento com um aluno e o julgamento que virou fenômeno de mídia nos Estados Unidos, revisitados com novos relatos.",
         "lancamento": "2026-12-16", "aliases": ["a deadly affair the pamela smart story", "um envolvimento fatal", "pamela smart"]},
        {"titulo": "A Estrela de Belém", "ano": "2017",
         "capa": "https://images.metahub.space/poster/small/tt4587656/img",
         "fundo": "https://images.metahub.space/background/medium/tt4587656/img",
         "imdb_id": "tt4587656", "tipo": "movie",
         "sinopse": "Animação natalina: o burrinho Bo foge do moinho e, ao lado da ovelha Ruth e da pomba Dave, segue a estrela e vira herói da primeira noite de Natal.",
         "lancamento": "2026-12-16", "aliases": ["the star", "a estrela de belem"]},
        {"titulo": "A Mansão Savage", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt31349852/img",
         "fundo": "https://images.metahub.space/background/medium/tt31349852/img",
         "imdb_id": "tt31349852", "tipo": "movie",
         "sinopse": "Comédia de época: uma família aristocrática endividada tenta manter as aparências na mansão dos Savage enquanto criados, visitas e segredos transformam a casa num caos.",
         "lancamento": "2026-12-16", "aliases": ["savage house", "a mansao savage"]},
        {"titulo": "Uma Sexta-Feira Mais Louca Ainda", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt31956415/img",
         "fundo": "https://images.metahub.space/background/medium/tt31956415/img",
         "imdb_id": "tt31956415", "tipo": "movie",
         "sinopse": "Tess e Anna estão de volta: anos depois da troca de corpos, mãe e filha enfrentam uma nova confusão de identidades, agora com uma nova geração da família no meio.",
         "lancamento": "2026-12-16", "aliases": ["freakier friday", "uma sexta feira mais louca ainda"]},
        {"titulo": "Os Campeões", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39385923/img",
         "fundo": "https://images.metahub.space/background/medium/tt39385923/img",
         "imdb_id": "tt39385923", "tipo": "movie",
         "sinopse": "Comédia dramática italiana: um treinador de basquete de temperamento explosivo é condenado a prestar serviço comunitário e precisa comandar um time de jogadores com deficiência intelectual rumo a um torneio que muda a vida de todos.",
         "lancamento": "2026-12-15", "aliases": ["the champs", "os campeoes"]},
        {"titulo": "Noites Brutais", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt15791034/img",
         "fundo": "https://images.metahub.space/background/medium/tt15791034/img",
         "imdb_id": "tt15791034", "tipo": "movie",
         "sinopse": "Terror de Zach Cregger: uma jovem chega a uma casa alugada em Detroit e descobre que outra pessoa já está hospedada lá. O constrangimento inicial vira pesadelo quando os dois percebem que há algo muito mais assustador escondido na casa.",
         "lancamento": "2026-12-15", "aliases": ["barbarian", "noites brutais"]},
        {"titulo": "É Preciso Acreditar", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt15685360/img",
         "fundo": "https://images.metahub.space/background/medium/tt15685360/img",
         "imdb_id": "tt15685360", "tipo": "movie",
         "sinopse": "Drama baseado em história real: um time infantil de beisebol do Texas dedica a temporada ao pai de um dos jogadores e, contra todas as apostas, avança até a final do campeonato mundial da categoria.",
         "lancamento": "2026-12-15", "aliases": ["you gotta believe", "e preciso acreditar"]},
        {"titulo": "Um Robô em Curto Circuito", "ano": "1986",
         "capa": "https://images.metahub.space/poster/small/tt0091949/img",
         "fundo": "https://images.metahub.space/background/medium/tt0091949/img",
         "imdb_id": "tt0091949", "tipo": "movie",
         "sinopse": "Clássico da comédia: um robô militar atingido por um raio ganha consciência, foge do laboratório e passa a descobrir o mundo como uma criança curiosa, enquanto os criadores tentam recuperá-lo.",
         "lancamento": "2026-12-15", "aliases": ["short circuit", "um robo em curto circuito"]},
        {"titulo": "A Sudden Case of Christmas", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt32352172/img",
         "fundo": "https://images.metahub.space/background/medium/tt32352172/img",
         "imdb_id": "tt32352172", "tipo": "movie",
         "sinopse": "Comédia natalina em família: uma menina tenta salvar o casamento dos pais e o Natal da família com um plano cheio de confusões, encontros e segundas chances.",
         "lancamento": "2026-12-15", "aliases": ["a sudden case of christmas"]},
        {"titulo": "Eu & Você na Toscana", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt36352591/img",
         "fundo": "https://images.metahub.space/background/medium/tt36352591/img",
         "imdb_id": "tt36352591", "tipo": "movie",
         "sinopse": "Romance com Halle Bailey e Regé-Jean Page: uma jovem viaja para a Toscana e, entre vinhedos, família e encontros inesperados, descobre um amor que muda os planos da viagem e da vida dela.",
         "lancamento": "2026-12-13", "aliases": ["you me & tuscany", "eu e voce na toscana", "eu & voce na toscana"]},
        {"titulo": "Código Preto", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt30988739/img",
         "fundo": "https://images.metahub.space/background/medium/tt30988739/img",
         "imdb_id": "tt30988739", "tipo": "movie",
         "sinopse": "Thriller de espionagem de Steven Soderbergh com Michael Fassbender e Cate Blanchett: um agente de inteligência precisa investigar um vazamento perigoso e descobre que a principal suspeita pode estar dentro da própria casa.",
         "lancamento": "2026-12-13", "aliases": ["black bag", "codigo preto"]},
        {"titulo": "Dia D", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt15047880/img",
         "fundo": "https://images.metahub.space/background/medium/tt15047880/img",
         "imdb_id": "tt15047880", "tipo": "movie",
         "sinopse": "Ficção científica de Steven Spielberg com Emily Blunt: um evento inexplicável transmitido ao vivo pela TV mergulha o mundo numa crise global, enquanto segredos militares vêm à tona.",
         "lancamento": "2026-12-12", "aliases": ["disclosure day", "dia d"]},
        {"titulo": "O Convite", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt14173636/img",
         "fundo": "https://images.metahub.space/background/medium/tt14173636/img",
         "imdb_id": "tt14173636", "tipo": "movie",
         "sinopse": "Comédia dirigida e estrelada por Olivia Wilde: um convite inesperado coloca um casal diante de situações constrangedoras e decisões que testam o relacionamento dos dois.",
         "lancamento": "2026-12-12", "aliases": ["the invite", "o convite"]},
        {"titulo": "Em Nome de Outro", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38973703/img",
         "fundo": "https://images.metahub.space/background/medium/tt38973703/img",
         "imdb_id": "tt38973703", "tipo": "movie",
         "sinopse": "Na manhã da véspera de Natal, um homem entra numa delegacia e confessa ter matado duas pessoas, talvez três. A confissão se liga a um caso que parecia encerrado e a um crime impossível, abrindo um jogo de manipulação cheio de reviravoltas.",
         "lancamento": "2026-12-11", "aliases": ["proxies", "en nombre de otro", "em nome de outro"]},
        {"titulo": "Da Magia à Sedução 2", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt32588798/img",
         "fundo": "https://images.metahub.space/background/medium/tt32588798/img",
         "imdb_id": "tt32588798", "tipo": "movie",
         "sinopse": "Sally e Gillian Owens estão de volta. As irmãs bruxas precisam enfrentar a antiga maldição que ameaça a família, agora com uma nova geração envolvida nos segredos e feitiços das Owens.",
         "lancamento": "2026-12-11", "aliases": ["practical magic 2", "da magia a seducao 2"]},
        {"titulo": "Bolão da Firma", "ano": "2026",
         "capa": "https://br.web.img2.acsta.net/r_1280_720/img/22/9c/229c30e85bba0afaaa2d3821c770229b.jpg",
         "fundo": "https://br.web.img2.acsta.net/r_1280_720/img/22/9c/229c30e85bba0afaaa2d3821c770229b.jpg",
         "imdb_id": "", "tipo": "movie",
         "sinopse": "Seis colegas de uma empresa de colchões, cansados do chefe autoritário, fazem juntos um bolão da loteria e acertam todos os números. A alegria dura pouco: o bilhete premiado some dentro da firma e começa uma confusão cheia de desconfiança e humor.",
         "lancamento": "2026-12-11", "aliases": ["bolao da firma"]},
        {"titulo": "Dia Ruim", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37593192/img",
         "fundo": "https://images.metahub.space/background/medium/tt37593192/img",
         "imdb_id": "tt37593192", "tipo": "movie",
         "sinopse": "Joy, uma mãe solo, só quer cumprir a promessa de assistir ao jogo de futebol da filha. Mas o dia desanda de vez: carro guinchado, confusão numa consulta médica e até suspeita de assalto a banco por causa de 30 dólares.",
         "lancamento": "2026-12-11", "aliases": ["bad day", "dia ruim"]},
        {"titulo": "Em Ondas", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt27672817/img",
         "fundo": "https://images.metahub.space/background/medium/tt27672817/img",
         "imdb_id": "tt27672817", "tipo": "movie",
         "sinopse": "Animação baseada em história real: AJ, um jovem tímido que ama desenhar e andar de skate, se apaixona por Kristen, surfista apaixonada pelo mar. Entre ondas, amigos e memórias, os dois vivem um amor que muda suas vidas para sempre.",
         "lancamento": "2026-12-11", "aliases": ["in waves", "em ondas"]},
    ],
    "serie": [
        {"titulo": "Sob Influência: A Coreia das Drogas", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt52775411/img",
         "fundo": "https://images.metahub.space/background/medium/tt52775411/img",
         "imdb_id": "tt52775411", "tipo": "series",
         "sinopse": "Estreia da série documental da Netflix, em 7 episódios: três anos de investigação sobre como as drogas se espalharam pela Coreia do Sul, do tráfico por aplicativos de mensagem ao escândalo Burning Sun e ao alcance entre adolescentes e escolas, com relatos de quem usou, vendeu e investigou.",
         "lancamento": "2026-12-29", "aliases": ["sob influencia a coreia das drogas", "high korea under the influence", "high korea"]},
        {"titulo": "Fable", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt28329410/img",
         "fundo": "https://images.metahub.space/background/medium/tt28329410/img",
         "imdb_id": "tt28329410", "tipo": "series",
         "sinopse": "Anime com os 25 episódios da 1ª temporada: Akira Sato, matador lendário da yakuza capaz de eliminar um alvo em segundos, recebe a ordem de viver um ano como cidadão comum em Osaka, sem matar ninguém — e a vida normal se mostra bem mais difícil que o crime.",
         "lancamento": "2026-12-29", "aliases": ["fable", "the fable"]},
        {"titulo": "Only Murders in London", "ano": "2021",
         "capa": "https://images.metahub.space/poster/small/tt11691774/img",
         "fundo": "https://images.metahub.space/background/medium/tt11691774/img",
         "imdb_id": "tt11691774", "tipo": "series",
         "sinopse": "6ª temporada, episódio 6, 'London Bridges': Charles, Oliver e Mabel se separam pelas ruas de Londres atrás de pistas sobre a morte de Cinda Canning, e um suspeito que parecia culpado fica menos suspeito enquanto alguém bem mais próximo se mostra perigoso. Com Steve Martin, Martin Short e Selena Gomez.",
         "lancamento": "2026-12-29", "aliases": ["only murders in london", "only murders in the building"]},
        {"titulo": "Entre Fãs com Tiago Abravanel", "ano": "2026",
         "capa": "https://farandula.co/wp-content/uploads/2026/11/EFS_107_03_V2-1024x576.jpg",
         "fundo": "https://farandula.co/wp-content/uploads/2026/11/EFS_107_03_V2-1024x576.jpg",
         "imdb_id": "", "tipo": "series",
         "sinopse": "1ª temporada, episódio 6: Tiago Abravanel segue pelo Brasil conhecendo fãs que transformaram a paixão em modo de vida, entre coleções extraordinárias e comunidades, em histórias de afeto, identidade e pertencimento.",
         "lancamento": "2026-12-29", "aliases": ["entre fas com tiago abravanel", "entre fas", "entre fans"]},
        {"titulo": "One Night in Idaho: Catching a Killer", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt32810392/img",
         "fundo": "https://images.metahub.space/background/medium/tt32810392/img",
         "imdb_id": "tt32810392", "tipo": "series",
         "sinopse": "2ª temporada, com 3 episódios: a série documental volta ao assassinato de quatro estudantes da Universidade de Idaho, em 2022, agora pelo olhar dos investigadores da cidade pequena que caçaram o culpado, com imagens de câmeras corporais e entrevistas.",
         "lancamento": "2026-12-28", "aliases": ["one night in idaho", "one night in idaho catching a killer"]},
        {"titulo": "Making Magic: Bastidores de Harry Potter", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt13918446/img",
         "fundo": "https://images.metahub.space/background/medium/tt13918446/img",
         "imdb_id": "", "tipo": "series",
         "sinopse": "Estreia da docussérie de bastidores da nova série Harry Potter, com os episódios 1 e 2: o trabalho de elenco, cenários, figurinos e efeitos práticos que deu vida a Hogwarts, um episódio documental para cada episódio da temporada.",
         "lancamento": "2026-12-28", "aliases": ["making magic", "making magic bastidores de harry potter", "behind the scenes of harry potter"]},
        {"titulo": "CoComelon", "ano": "2018",
         "capa": "https://images.metahub.space/poster/small/tt12427840/img",
         "fundo": "https://images.metahub.space/background/medium/tt12427840/img",
         "imdb_id": "tt12427840", "tipo": "series",
         "sinopse": "16ª temporada: JJ e a família voltam com novas cantigas e histórias curtinhas para os pequenos aprenderem letras, números, sons dos animais e bons hábitos brincando.",
         "lancamento": "2026-12-28", "aliases": ["cocomelon"]},
        {"titulo": "Jesse James West", "ano": "2026",
         "capa": "https://www.whats-on-netflix.com/wp-content/uploads/2026/12/fitness-youtuber-coming-to-netflix.jpg",
         "fundo": "https://www.whats-on-netflix.com/wp-content/uploads/2026/12/fitness-youtuber-coming-to-netflix.jpg",
         "imdb_id": "", "tipo": "series",
         "sinopse": "Estreia na Netflix: o criador fitness Jesse James West explora o mundo da saúde, dos treinos e da cultura das academias com desafios malucos, disputas cara a cara e histórias de estilo de vida.",
         "lancamento": "2026-12-28", "aliases": ["jesse james west"]},
        {"titulo": "Psyren", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39181351/img",
         "fundo": "https://images.metahub.space/background/medium/tt39181351/img",
         "imdb_id": "tt39181351", "tipo": "series",
         "sinopse": "Episódio 10, o final da temporada do anime: Ageha e os outros participantes do jogo Psyren encaram a verdade sobre o mundo em ruínas para onde são levados e tentam voltar vivos para casa.",
         "lancamento": "2026-12-28", "aliases": ["psyren"]},
        {"titulo": "Os Assassinatos de Åre", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt23664162/img",
         "fundo": "https://images.metahub.space/background/medium/tt23664162/img",
         "imdb_id": "tt23664162", "tipo": "series",
         "sinopse": "2ª temporada completa, com 6 episódios: um ano depois da primeira temporada, com o Natal se aproximando na estação de esqui sueca de Åre, a policial Hanna Ahlander e Daniel Lindskog encaram dois novos casos. Com Carla Sehn e Kardo Razzazi, dos livros de Viveca Sten.",
         "lancamento": "2026-12-27", "aliases": ["os assassinatos de are", "the are murders", "aremorden"]},
        {"titulo": "Blue Box", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt32639706/img",
         "fundo": "https://images.metahub.space/background/medium/tt32639706/img",
         "imdb_id": "tt32639706", "tipo": "series",
         "sinopse": "Episódio 12 da 2ª temporada, o final da temporada: Taiki decide o torneio de calouros de badminton e a história avança para o Dia dos Namorados, com Chinatsu e Ayame preparando chocolates pensando em alguém especial.",
         "lancamento": "2026-12-27", "aliases": ["blue box", "ao no hako"]},
        {"titulo": "Spirit Circle", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt50591156/img",
         "fundo": "https://images.metahub.space/background/medium/tt50591156/img",
         "imdb_id": "tt50591156", "tipo": "series",
         "sinopse": "Estreia do anime, com os episódios 1 a 7 de uma vez: Fuuta Okeya, garoto comum de 14 anos que enxerga espíritos, descobre que o espírito que o acompanha guarda segredos de suas vidas passadas.",
         "lancamento": "2026-12-27", "aliases": ["spirit circle"]},
        {"titulo": "Ludwig", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt27846061/img",
         "fundo": "https://images.metahub.space/background/medium/tt27846061/img",
         "imdb_id": "tt27846061", "tipo": "series",
         "sinopse": "Especial de Natal: John Ludwig Taylor, o criador de quebra-cabeças que se passa pelo irmão detetive, investiga um assassinato num hotel natalino isolado pela neve em Yorkshire, com David Suchet entre os suspeitos. Com David Mitchell.",
         "lancamento": "2026-12-27", "aliases": ["ludwig"]},
        {"titulo": "Animais Excêntricos", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt50930548/img",
         "fundo": "https://images.metahub.space/background/medium/tt50930548/img",
         "imdb_id": "tt50930548", "tipo": "series",
         "sinopse": "Série documental da National Geographic em 3 episódios, narrada e produzida por Ryan Reynolds: os animais mais estranhos do planeta, da aranha vegetariana aos pinguins que escorregam nas pedras, filmados em cinco continentes.",
         "lancamento": "2026-12-26", "aliases": ["animais excentricos", "animal oddballs"]},
        {"titulo": "Joia Sagrada", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt41939482/img",
         "fundo": "https://images.metahub.space/background/medium/tt41939482/img",
         "imdb_id": "tt41939482", "tipo": "series",
         "sinopse": "Episódio 8: drama histórico coreano com Ahn Bo-hyun e Claudia Kim — na Coreia do século XIII, uma expedição parte em busca de uma joia sagrada perdida, entre guerra, fé e ambição.",
         "lancamento": "2026-12-27", "aliases": ["joia sagrada", "sacred jewel"]},
        {"titulo": "A Dália Roxa", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37140489/img",
         "fundo": "https://images.metahub.space/background/medium/tt37140489/img",
         "imdb_id": "tt37140489", "tipo": "series",
         "sinopse": "Episódio 7: drama chinês com Alyssa Chia e Chen Jingke — uma empresária recém-divorciada, após traição e o colapso do negócio, se envolve com um ex-atleta endividado em meio a conflitos familiares.",
         "lancamento": "2026-12-27", "aliases": ["a dalia roxa", "purple dahlia"]},
        {"titulo": "Cook Like an Italian with Gabe Bertaccini", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt50741252/img",
         "fundo": "https://images.metahub.space/background/medium/tt50741252/img",
         "imdb_id": "tt50741252", "tipo": "series",
         "sinopse": "Estreia da série culinária do Food Network: o chef Gabe Bertaccini ensina receitas italianas de verdade, com ingredientes simples, técnica e muita história de família à mesa.",
         "lancamento": "2026-12-26", "aliases": ["cook like an italian", "cook like an italian with gabe bertaccini", "gabe bertaccini"]},
        {"titulo": "Só Acontece na Flórida", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt33745056/img",
         "fundo": "https://images.metahub.space/background/medium/tt33745056/img",
         "imdb_id": "tt33745056", "tipo": "series",
         "sinopse": "Episódio 4 da 3ª temporada: histórias reais e absurdas da Flórida reconstituídas por atores e comediantes, com casos que vão de kitesurfe em furacão a travessia do Atlântico numa roda de hamster.",
         "lancamento": "2026-12-26", "aliases": ["it's florida, man", "its florida man", "so acontece na florida"]},
        {"titulo": "Chibi Tiny Tales", "ano": "2020",
         "capa": "https://images.metahub.space/poster/small/tt21204640/img",
         "fundo": "https://images.metahub.space/background/medium/tt21204640/img",
         "imdb_id": "tt21204640", "tipo": "series",
         "sinopse": "Novo episódio da 8ª temporada: curtas animados com os personagens da Disney em versão chibi, em aventuras rapidinhas e sem falas, perfeitas para a criançada.",
         "lancamento": "2026-12-26", "aliases": ["chibi tiny tales"]},
        {"titulo": "Harry Potter e a Pedra Filosofal", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt13918446/img",
         "fundo": "https://images.metahub.space/background/medium/tt13918446/img",
         "imdb_id": "tt13918446", "tipo": "series",
         "sinopse": "Estreia da nova série Harry Potter, com os episódios 1 e 2: Harry descobre que é bruxo, deixa a casa dos tios e começa sua vida em Hogwarts, onde faz amigos e ouve falar da Pedra Filosofal. Temporada com 8 episódios.",
         "lancamento": "2026-12-25", "aliases": ["harry potter e a pedra filosofal", "harry potter", "harry potter and the philosopher s stone"]},
        {"titulo": "Blue Exorcist", "ano": "2011",
         "capa": "https://images.metahub.space/poster/small/tt1799631/img",
         "fundo": "https://images.metahub.space/background/medium/tt1799631/img",
         "imdb_id": "tt1799631", "tipo": "series",
         "sinopse": "4ª temporada, primeira parte Beyond the Snow Saga, com 12 episódios: Rin e Yukio Okumura partem em busca da mentora Shura, desaparecida no norte nevado do Japão, e revelações do passado dela vêm à tona.",
         "lancamento": "2026-12-25", "aliases": ["blue exorcist", "ao no exorcist", "beyond the snow saga"]},
        {"titulo": "O Espetáculo Vai Começar", "ano": "2026",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/649/1622955.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/649/1622955.jpg",
         "imdb_id": "tt35685457", "tipo": "series",
         "sinopse": "Parte 3, episódios 16 a 22, final da série: Min-ja e Dong-gu, agora empresários no negócio musical coreano dos anos 1960 a 1980, veem Min-hui estrear na TV enquanto a relação entre as irmãs racha. Com Song Hye-kyo e Gong Yoo.",
         "lancamento": "2026-12-25", "aliases": ["tantara", "o espetaculo vai comecar"]},
        {"titulo": "Dexter: Resurrection", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt33043892/img",
         "fundo": "https://images.metahub.space/background/medium/tt33043892/img",
         "imdb_id": "tt33043892", "tipo": "series",
         "sinopse": "2ª temporada, episódio 9, penúltimo da temporada: Dexter corre para ficar à frente da polícia de Nova York e do Assassino dos Cinco Distritos, enquanto Harrison encara segredos enterrados. Com Michael C. Hall.",
         "lancamento": "2026-12-25", "aliases": ["dexter resurrection", "dexter ressurreicao"]},
        {"titulo": "Yellowjackets", "ano": "2021",
         "capa": "https://images.metahub.space/poster/small/tt11041332/img",
         "fundo": "https://images.metahub.space/background/medium/tt11041332/img",
         "imdb_id": "tt11041332", "tipo": "series",
         "sinopse": "4ª e última temporada, episódio 6: Van reaparece de longe, a vida política de Tai gera atritos e o caos na vizinhança obriga Shauna a se conter. O time de futebol feminino que sobreviveu ao acidente segue assombrado pelo passado.",
         "lancamento": "2026-12-25", "aliases": ["yellowjackets"]},
        {"titulo": "Frisco King", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt37196475/img",
         "fundo": "https://images.metahub.space/background/medium/tt37196475/img",
         "imdb_id": "tt37196475", "tipo": "series",
         "sinopse": "Episódio 3: derivada de Tulsa King com Samuel L. Jackson — Russell Lee Washington Jr. recusa uma ordem de matar Dwight, vai para Frisco, no Texas, e tenta construir um novo império no subúrbio.",
         "lancamento": "2026-12-25", "aliases": ["frisco king"]},
        {"titulo": "Tokyo Revengers", "ano": "2021",
         "capa": "https://images.metahub.space/poster/small/tt13196080/img",
         "fundo": "https://images.metahub.space/background/medium/tt13196080/img",
         "imdb_id": "tt13196080", "tipo": "series",
         "sinopse": "Episódio 13, final da 4ª temporada: Takemichi encara o desfecho da luta para salvar Hinata e mudar o destino de Mikey e da Tokyo Manji Gang.",
         "lancamento": "2026-12-25", "aliases": ["tokyo revengers"]},
        {"titulo": "Emily em Paris", "ano": "2020",
         "capa": "https://images.metahub.space/poster/small/tt8962124/img",
         "fundo": "https://images.metahub.space/background/medium/tt8962124/img",
         "imdb_id": "tt8962124", "tipo": "series",
         "sinopse": "6ª e última temporada, com os 10 episódios de uma vez: Emily Cooper encerra sua trajetória entre Paris, Mônaco e Grécia, dividida entre a carreira no marketing, os amigos e a decisão final sobre sua vida amorosa. Com Lily Collins.",
         "lancamento": "2026-12-24", "aliases": ["emily em paris", "emily in paris"]},
        {"titulo": "Nocturne", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt26598805/img",
         "fundo": "https://images.metahub.space/background/medium/tt26598805/img",
         "imdb_id": "tt26598805", "tipo": "series",
         "sinopse": "Episódio 10, final da temporada: um ex-soldado vira detetive de homicídios e se muda para uma cidade pequena, onde a família e a comunidade entram na mira de uma ameaça sombria.",
         "lancamento": "2026-12-23", "aliases": ["nocturne"]},
        {"titulo": "12 12 12", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt32375763/img",
         "fundo": "https://images.metahub.space/background/medium/tt32375763/img",
         "imdb_id": "tt32375763", "tipo": "series",
         "sinopse": "Episódio 8, final da temporada: suspense de assalto contado em três linhas do tempo — 12 meses de planejamento, 12 horas do roubo em Zurique e os 12 dias seguintes, com um agente do FBI no encalço do criminoso.",
         "lancamento": "2026-12-23", "aliases": ["12 12 12"]},
        {"titulo": "TIMBERLAKE", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt52101992/img",
         "fundo": "https://images.metahub.space/background/medium/tt52101992/img",
         "imdb_id": "tt52101992", "tipo": "series",
         "sinopse": "Parte 4, episódio final da docussérie em quatro partes sobre a vida e a carreira de Justin Timberlake, do sucesso com o *NSYNC à fase solo, com arquivo inédito e depoimentos próximos.",
         "lancamento": "2026-12-23", "aliases": ["timberlake"]},
        {"titulo": "Stick", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt31710249/img",
         "fundo": "https://images.metahub.space/background/medium/tt31710249/img",
         "imdb_id": "tt31710249", "tipo": "series",
         "sinopse": "2ª temporada, episódio 9: Pryce Cahill, ex-golfista profissional, segue orientando o jovem talento Santi no circuito profissional, onde talento vira expectativa. Com Owen Wilson.",
         "lancamento": "2026-12-23", "aliases": ["stick"]},
        {"titulo": "Bad Monkey", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt15203646/img",
         "fundo": "https://images.metahub.space/background/medium/tt15203646/img",
         "imdb_id": "tt15203646", "tipo": "series",
         "sinopse": "2ª temporada, episódio 4: na Flórida, o ex-policial Andrew Yancy investiga um assassinato enquanto vira alvo de um criminoso poderoso. Com Vince Vaughn.",
         "lancamento": "2026-12-23", "aliases": ["bad monkey"]},
        {"titulo": "Midnight Diner: Tokyo Stories", "ano": "2016",
         "capa": "https://images.metahub.space/poster/small/tt6150576/img",
         "fundo": "https://images.metahub.space/background/medium/tt6150576/img",
         "imdb_id": "tt6150576", "tipo": "series",
         "sinopse": "3ª temporada, episódio 10, final: num pequeno restaurante que só abre de madrugada em Tóquio, o cozinheiro ouve as histórias dos clientes enquanto prepara o prato que cada um pede.",
         "lancamento": "2026-12-23", "aliases": ["midnight diner tokyo stories", "midnight diner"]},
        {"titulo": "NCIS: Nova York", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt41814550/img",
         "fundo": "https://images.metahub.space/background/medium/tt41814550/img",
         "imdb_id": "tt41814550", "tipo": "series",
         "sinopse": "1ª temporada, episódio 5: Sam Hanna volta a Nova York e lidera uma nova equipe do NCIS em investigações ligadas ao universo militar.",
         "lancamento": "2026-12-23", "aliases": ["ncis nova york", "ncis new york"]},
        {"titulo": "Maxton Hall: O Mundo Entre Nós", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt27792190/img",
         "fundo": "https://images.metahub.space/background/medium/tt27792190/img",
         "imdb_id": "tt27792190", "tipo": "series",
         "sinopse": "Temporada final, episódios 5 e 6: Ruby e James enfrentam os segredos da elite de Maxton Hall e as escolhas que decidem o futuro dos dois, no desfecho da série.",
         "lancamento": "2026-12-23", "aliases": ["maxton hall", "maxton hall o mundo entre nos"]},
        {"titulo": "Beast Games", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt31812476/img",
         "fundo": "https://images.metahub.space/background/medium/tt31812476/img",
         "imdb_id": "tt31812476", "tipo": "series",
         "sinopse": "3ª temporada, episódios novos: competidores de dezenas de países seguem nos desafios extremos do reality do MrBeast, disputando um prêmio milionário com eliminações a cada episódio.",
         "lancamento": "2026-12-23", "aliases": ["beast games"]},
        {"titulo": "Disney Twisted-Wonderland: O Episódio de Savanaclaw", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt28306749/img",
         "fundo": "https://images.metahub.space/background/medium/tt28306749/img",
         "imdb_id": "tt28306749", "tipo": "series",
         "sinopse": "Novo episódio do anime: Yuuken segue na Night Raven College, escola de magia inspirada nos vilões da Disney, agora no dormitório Savanaclaw, entre rivalidades, torneios e segredos.",
         "lancamento": "2026-12-23", "aliases": ["disney twisted wonderland", "twisted wonderland", "o episodio de savanaclaw"]},
        {"titulo": "Menos é Demais", "ano": "2017",
         "capa": "https://images.metahub.space/poster/small/tt6856332/img",
         "fundo": "https://images.metahub.space/background/medium/tt6856332/img",
         "imdb_id": "tt6856332", "tipo": "series",
         "sinopse": "7ª temporada, episódio 2: a família Tanner-Fuller segue reunida na casa de São Francisco, entre filhos crescendo, romances e as confusões de três gerações sob o mesmo teto.",
         "lancamento": "2026-12-23", "aliases": ["fuller house", "menos e demais"]},
        {"titulo": "Only Murders in London", "ano": "2021",
         "capa": "https://images.metahub.space/poster/small/tt11691774/img",
         "fundo": "https://images.metahub.space/background/medium/tt11691774/img",
         "imdb_id": "tt11691774", "tipo": "series",
         "sinopse": "6ª temporada, episódios 5 e 6: Charles, Oliver e Mabel seguem investigando assassinatos e gravando o podcast de sucesso, agora com novos suspeitos e reviravoltas em Londres.",
         "lancamento": "2026-12-22", "aliases": ["only murders in london", "only murders in the building"]},
        {"titulo": "A Bordo: Rota de Risco", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt22299034/img",
         "fundo": "https://images.metahub.space/background/medium/tt22299034/img",
         "imdb_id": "tt22299034", "tipo": "series",
         "sinopse": "Minissérie britânica de suspense em 6 episódios com Katherine Kelly: Jo Conran, comissária de bordo e mãe solo, é chantageada por uma organização criminosa e obrigada a transportar drogas nos voos para proteger o filho, preso na Bulgária por um assassinato que diz não ter cometido.",
         "lancamento": "2026-12-22", "aliases": ["a bordo rota de risco", "a bordo", "in flight"]},
        {"titulo": "Emergency Room 24 Hours", "ano": "1999",
         "capa": "https://images.metahub.space/poster/small/tt0989779/img",
         "fundo": "https://images.metahub.space/background/medium/tt0989779/img",
         "imdb_id": "tt0989779", "tipo": "series",
         "sinopse": "Drama médico japonês: a rotina intensa de uma equipe de emergência hospitalar, entre casos urgentes, decisões em segundos e a vida de quem salva vidas todos os dias. Chegam as temporadas 1 a 5.",
         "lancamento": "2026-12-21", "aliases": ["emergency room 24 hours"]},
        {"titulo": "Hirugao", "ano": "2014",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/159/399048.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/159/399048.jpg",
         "imdb_id": "", "tipo": "series",
         "sinopse": "Drama japonês: duas donas de casa, presas a casamentos sem paixão, se envolvem em relacionamentos extraconjugais durante as tardes dos dias úteis, entre desejo, culpa e a busca por uma vida própria.",
         "lancamento": "2026-12-21", "aliases": ["hirugao", "hirugao love affairs in the afternoon"]},
        {"titulo": "The Confidence Man JP", "ano": "2018",
         "capa": "https://images.metahub.space/poster/small/tt8258938/img",
         "fundo": "https://images.metahub.space/background/medium/tt8258938/img",
         "imdb_id": "tt8258938", "tipo": "series",
         "sinopse": "Série japonesa de comédia e golpes: um trio de vigaristas monta planos elaborados, com disfarces e encenações, para tirar dinheiro de empresários e criminosos gananciosos.",
         "lancamento": "2026-12-21", "aliases": ["the confidence man jp", "confidence man jp"]},
        {"titulo": "Galileo", "ano": "2007",
         "capa": "https://images.metahub.space/poster/small/tt1118526/img",
         "fundo": "https://images.metahub.space/background/medium/tt1118526/img",
         "imdb_id": "tt1118526", "tipo": "series",
         "sinopse": "Série japonesa: Yukawa Manabu, físico genial e professor universitário conhecido como detetive Galileo, usa a ciência para desvendar mistérios que parecem impossíveis, ao lado da policial novata Utsumi Kaoru. Chegam as duas primeiras temporadas.",
         "lancamento": "2026-12-21", "aliases": ["galileo", "detective galileo"]},
        {"titulo": "Long Vacation", "ano": "1996",
         "capa": "https://images.metahub.space/poster/small/tt0116910/img",
         "fundo": "https://images.metahub.space/background/medium/tt0116910/img",
         "imdb_id": "tt0116910", "tipo": "series",
         "sinopse": "Drama romântico japonês: Sena, pianista em busca do próprio caminho, e Minami, modelo deixada pelo noivo no dia do casamento, acabam dividindo o mesmo apartamento. Entre encontros, recomeços e música, os dois aprendem a reconstruir a vida.",
         "lancamento": "2026-12-21", "aliases": ["long vacation"]},
        {"titulo": "Yamato Nadeshiko", "ano": "2000",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/159/399544.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/159/399544.jpg",
         "imdb_id": "", "tipo": "series",
         "sinopse": "Romance japonês: Sakurako, que cresceu na pobreza e sonha casar com um homem rico para nunca mais passar necessidade, conhece Osuke, um acadêmico brilhante que largou os estudos para tocar a peixaria do pai. Ela se apaixona achando que ele é milionário.",
         "lancamento": "2026-12-21", "aliases": ["yamato nadeshiko"]},
        {"titulo": "Outdoor Boys", "ano": "2015",
         "capa": "https://images.metahub.space/poster/small/tt24948828/img",
         "fundo": "https://images.metahub.space/background/medium/tt24948828/img",
         "imdb_id": "tt24948828", "tipo": "series",
         "sinopse": "Série de aventura ao ar livre com acampamentos, pesca, construção de abrigos e desafios na natureza, em episódios para toda a família acompanhar a vida fora da cidade.",
         "lancamento": "2026-12-21", "aliases": ["outdoor boys"]},
        {"titulo": "Escola pra Cachorro", "ano": "2009",
         "capa": "https://images.metahub.space/poster/small/tt1663737/img",
         "fundo": "https://images.metahub.space/background/medium/tt1663737/img",
         "imdb_id": "tt1663737", "tipo": "series",
         "sinopse": "Desenho animado para a criançada: uma turminha de cachorrinhos aprende, brinca e vive pequenas aventuras na escola feita especialmente para eles.",
         "lancamento": "2026-12-21", "aliases": ["escola pra cachorro", "dog school"]},
        {"titulo": "A Idade Dourada", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt4406178/img",
         "fundo": "https://images.metahub.space/background/medium/tt4406178/img",
         "imdb_id": "tt4406178", "tipo": "series",
         "sinopse": "Episódio final da 4ª temporada: Marian parte secretamente para a Filadélfia e a ausência repentina dela provoca uma série de acontecimentos que afetam as famílias van Rhijn e Russell na alta sociedade de Nova York.",
         "lancamento": "2026-12-20", "aliases": ["the gilded age", "a idade dourada"]},
        {"titulo": "Sorry for Your Loss", "ano": "2018",
         "capa": "https://images.metahub.space/poster/small/tt8000638/img",
         "fundo": "https://images.metahub.space/background/medium/tt8000638/img",
         "imdb_id": "tt8000638", "tipo": "series",
         "sinopse": "Temporadas 1 e 2 com Elizabeth Olsen: Leigh Shaw tenta reconstruir a vida depois da morte repentina do marido, entre o luto, a família e segredos que ela nem imaginava.",
         "lancamento": "2026-12-19", "aliases": ["sorry for your loss", "sinto muito pela sua perda"]},
        {"titulo": "Chibiverse", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt21248600/img",
         "fundo": "https://images.metahub.space/background/medium/tt21248600/img",
         "imdb_id": "tt21248600", "tipo": "series",
         "sinopse": "5ª temporada da animação infantil da Disney: personagens queridos das séries do canal aparecem em versão chibi, pequenininhos e fofos, em histórias curtas e divertidas.",
         "lancamento": "2026-12-19", "aliases": ["chibiverse"]},
        {"titulo": "Tulsa King", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt16358384/img",
         "fundo": "https://images.metahub.space/background/medium/tt16358384/img",
         "imdb_id": "tt16358384", "tipo": "series",
         "sinopse": "Episódio final da 4ª temporada: Dwight 'The General' Manfredi tenta consolidar seu poder em Tulsa enquanto rivais e a família mafiosa de Nova York apertam o cerco.",
         "lancamento": "2026-12-18", "aliases": ["tulsa king"]},
        {"titulo": "Nick Cannon: Pai de 12", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt43098190/img",
         "fundo": "https://images.metahub.space/background/medium/tt43098190/img",
         "imdb_id": "tt43098190", "tipo": "series",
         "sinopse": "Reality sobre Nick Cannon, pai de 12 filhos com seis mães, equilibrando carreira, saúde e a rotina de uma família enorme sob os holofotes.",
         "lancamento": "2026-12-18", "aliases": ["raising the cannons", "nick cannon pai de 12"]},
        {"titulo": "Curtindo a Vida", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38935871/img",
         "fundo": "https://images.metahub.space/background/medium/tt38935871/img",
         "imdb_id": "tt38935871", "tipo": "series",
         "sinopse": "Animação adulta britânica: Des e Ray trabalham mal pagos com redes sociais na Ecofood, empresa 'verde' em Londres, entre romance de escritório, RH e ordens absurdas da matriz em Los Angeles.",
         "lancamento": "2026-12-18", "aliases": ["living the dream", "curtindo a vida"]},
        {"titulo": "Entre Terras", "ano": "2023",
         "capa": "https://images.metahub.space/poster/small/tt21994560/img",
         "fundo": "https://images.metahub.space/background/medium/tt21994560/img",
         "imdb_id": "tt21994560", "tipo": "series",
         "sinopse": "2ª temporada: duas décadas depois, María comanda as terras dos Cervantes e precisa proteger o patrimônio e o futuro dos filhos contra ganância, segredos e assassinatos.",
         "lancamento": "2026-12-18", "aliases": ["entre tierras", "entre terras"]},
        {"titulo": "O Maestro e o Mar", "ano": "2022",
         "capa": "https://images.metahub.space/poster/small/tt16447750/img",
         "fundo": "https://images.metahub.space/background/medium/tt16447750/img",
         "imdb_id": "tt16447750", "tipo": "series",
         "sinopse": "4ª e última temporada: o retorno a Paxos promete encerrar conflitos amorosos e familiares e as consequências do assassinato de Fanis.",
         "lancamento": "2026-12-18", "aliases": ["maestro", "o maestro e o mar"]},
        {"titulo": "O Segredo de Um Milhão de Dólares: México", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt51593681/img",
         "fundo": "https://images.metahub.space/background/medium/tt51593681/img",
         "imdb_id": "tt51593681", "tipo": "series",
         "sinopse": "Doze celebridades entram num jogo em que uma delas recebe secretamente uma bolada e precisa esconder isso dos outros, que tentam descobrir quem está com o dinheiro.",
         "lancamento": "2026-12-18", "aliases": ["o segredo de um milhao de dolares mexico", "million dollar secret mexico"]},
        {"titulo": "Além da Sociedade", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt43659288/img",
         "fundo": "https://images.metahub.space/background/medium/tt43659288/img",
         "imdb_id": "tt43659288", "tipo": "series",
         "sinopse": "Docussérie em três episódios: J.A. Bayona e o elenco de A Sociedade da Neve revisitam os Andes e os 50 anos após a tragédia, ao lado de sobreviventes e familiares.",
         "lancamento": "2026-12-18", "aliases": ["beyond society", "alem da sociedade"]},
        {"titulo": "O Megaverso de Chiranjeevi", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt50276390/img",
         "fundo": "https://images.metahub.space/background/medium/tt50276390/img",
         "imdb_id": "tt50276390", "tipo": "series",
         "sinopse": "Talk-show indiano em que Chiranjeevi conversa com ícones de várias gerações do cinema e revisita manchetes e memórias com a ajuda de um assistente de IA.",
         "lancamento": "2026-12-18", "aliases": ["o megaverso de chiranjeevi", "chiranjeevi megaverse"]},
        {"titulo": "Awkwafina: A Cozinheira Improvável", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt38992068/img",
         "fundo": "https://images.metahub.space/background/medium/tt38992068/img",
         "imdb_id": "tt38992068", "tipo": "series",
         "sinopse": "Episódio final da temporada: Awkwafina coloca à prova tudo o que aprendeu na jornada culinária para reerguer o restaurante chinês da família, na noite de abertura.",
         "lancamento": "2026-12-18", "aliases": ["awkwafina the unlikely cook", "awkwafina a cozinheira improvavel"]},
        {"titulo": "Terra Descansada", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt36634761/img",
         "fundo": "https://images.metahub.space/background/medium/tt36634761/img",
         "imdb_id": "tt36634761", "tipo": "series",
         "sinopse": "Drama inspirado nos contos de Jhumpa Lahiri: famílias indo-americanas em Cambridge e Boston vivem amor, saudade, perda e a busca por pertencimento entre duas culturas e várias gerações.",
         "lancamento": "2026-12-17", "aliases": ["unaccustomed earth", "terra descansada"]},
        {"titulo": "Quiztopia", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt35609216/img",
         "fundo": "https://images.metahub.space/background/medium/tt35609216/img",
         "imdb_id": "tt35609216", "tipo": "series",
         "sinopse": "Suspense japonês: num país onde a democracia desabou, um programa de perguntas e respostas virou a autoridade suprema. Quem vence ganha qualquer desejo; quem perde, trabalhos forçados — com o país inteiro assistindo.",
         "lancamento": "2026-12-17", "aliases": ["quiztopia"]},
        {"titulo": "Além do que os Olhos Veem", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39973316/img",
         "fundo": "https://images.metahub.space/background/medium/tt39973316/img",
         "imdb_id": "tt39973316", "tipo": "series",
         "sinopse": "Minissérie turca de suspense: a jornalista Ezgi Sezgin volta à cidade natal depois de anos e investiga a morte misteriosa de uma jovem, revelando segredos enterrados e confrontando o próprio passado.",
         "lancamento": "2026-12-17", "aliases": ["sonra gozler gorur", "hide and see", "alem do que os olhos veem"]},
        {"titulo": "Flores e Esperança", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt35704111/img",
         "fundo": "https://images.metahub.space/background/medium/tt35704111/img",
         "imdb_id": "tt35704111", "tipo": "series",
         "sinopse": "2ª temporada do drama sul-africano: Fleur e Werner preparam o casamento, mas uma reviravolta muda os planos, enquanto uma mulher de passado complicado volta à cidadezinha para reencontrar a família.",
         "lancamento": "2026-12-17", "aliases": ["tuiskoms", "flores e esperanca"]},
        {"titulo": "A História Não Contada", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt26658447/img",
         "fundo": "https://images.metahub.space/background/medium/tt26658447/img",
         "imdb_id": "tt26658447", "tipo": "series",
         "sinopse": "Novos episódios do romance policial chinês: um policial afastado para se recuperar e uma restauradora de antiguidades se aproximam entre segredos, investigação e um amor que nasce no meio do perigo.",
         "lancamento": "2026-12-17", "aliases": ["the story untold", "a historia nao contada"]},
        {"titulo": "Line of Fire", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt39365612/img",
         "fundo": "https://images.metahub.space/background/medium/tt39365612/img",
         "imdb_id": "tt39365612", "tipo": "series",
         "sinopse": "Episódio 7 da 1ª temporada: a linha de fogo aperta para os protagonistas, entre missões perigosas, lealdades testadas e decisões que não têm volta.",
         "lancamento": "2026-12-17", "aliases": ["line of fire"]},
        {"titulo": "Ted: A Série Animada", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt36881756/img",
         "fundo": "https://images.metahub.space/background/medium/tt36881756/img",
         "imdb_id": "tt36881756", "tipo": "series",
         "sinopse": "O urso de pelúcia mais boca-suja do cinema vira desenho animado: Ted segue aprontando com John em confusões adultas, piadas sem filtro e muita nostalgia.",
         "lancamento": "2026-12-17", "aliases": ["ted the animated series", "ted a serie animada", "ted"]},
        {"titulo": "Call Me Bae", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt21908964/img",
         "fundo": "https://images.metahub.space/background/medium/tt21908964/img",
         "imdb_id": "tt21908964", "tipo": "series",
         "sinopse": "2ª temporada: Bae segue tentando provar seu valor longe da vida de herdeira, entre trabalho, romances e as confusões de quem está aprendendo a se virar sozinha.",
         "lancamento": "2026-12-17", "aliases": ["call me bae"]},
        {"titulo": "O Ringue", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt28288478/img",
         "fundo": "https://images.metahub.space/background/medium/tt28288478/img",
         "imdb_id": "tt28288478", "tipo": "series",
         "sinopse": "2ª temporada da série francesa de MMA: um jovem lutador tenta subir no mundo das lutas mistas entre treinos brutais, rivalidades e a pressão de provar seu valor no ringue.",
         "lancamento": "2026-12-16", "aliases": ["the cage", "la cage", "o ringue"]},
        {"titulo": "Cozinhando com Bluey", "ano": "2018",
         "capa": "https://images.metahub.space/poster/small/tt7678620/img",
         "fundo": "https://images.metahub.space/background/medium/tt7678620/img",
         "imdb_id": "tt7678620", "tipo": "series",
         "sinopse": "Bluey e a família Heeler entram na cozinha em episódios curtos e divertidos, com receitas simples para fazer com as crianças e muita imaginação.",
         "lancamento": "2026-12-16", "aliases": ["cooking with bluey", "cozinhando com bluey", "bluey"]},
        {"titulo": "Aeroporto: Área Restrita", "ano": "2017",
         "capa": "https://images.metahub.space/poster/small/tt7579466/img",
         "fundo": "https://images.metahub.space/background/medium/tt7579466/img",
         "imdb_id": "tt7579466", "tipo": "series",
         "sinopse": "Final da 8ª temporada: agentes da Polícia Federal e da Receita Federal fiscalizam passageiros e cargas no maior aeroporto do Brasil, entre apreensões e histórias surpreendentes.",
         "lancamento": "2026-12-16", "aliases": ["aeroporto area restrita"]},
        {"titulo": "Os Simpsons", "ano": "1989",
         "capa": "https://images.metahub.space/poster/small/tt0096697/img",
         "fundo": "https://images.metahub.space/background/medium/tt0096697/img",
         "imdb_id": "tt0096697", "tipo": "series",
         "sinopse": "38ª temporada: Homer, Marge, Bart, Lisa e Maggie voltam com novas histórias de Springfield, sátira e os convidados mais inesperados da TV.",
         "lancamento": "2026-12-16", "aliases": ["the simpsons", "os simpsons"]},
        {"titulo": "Sunshine Girls", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt44230388/img",
         "fundo": "https://images.metahub.space/background/medium/tt44230388/img",
         "imdb_id": "tt44230388", "tipo": "series",
         "sinopse": "Drama adolescente: depois da separação dos pais, Olivia sai de Nova York e vira a aluna nova de uma escola na Califórnia, onde conhece uma influenciadora digital e uma garota apaixonada por cavalos. Juntas, elas encaram o primeiro ano e os dramas da família.",
         "lancamento": "2026-12-15", "aliases": ["sunshine girls"]},
        {"titulo": "One Piece", "ano": "1999",
         "capa": "https://images.metahub.space/poster/small/tt0388629/img",
         "fundo": "https://images.metahub.space/background/medium/tt0388629/img",
         "imdb_id": "tt0388629", "tipo": "series",
         "sinopse": "Temporada 36 do anime: Luffy e os Chapéus de Palha seguem navegando em busca do One Piece, enfrentando novos inimigos, ilhas misteriosas e batalhas que aproximam a tripulação do tesouro lendário.",
         "lancamento": "2026-12-15", "aliases": ["one piece"]},
        {"titulo": "Black Butler", "ano": "2008",
         "capa": "https://images.metahub.space/poster/small/tt1316554/img",
         "fundo": "https://images.metahub.space/background/medium/tt1316554/img",
         "imdb_id": "tt1316554", "tipo": "series",
         "sinopse": "Novas temporadas do anime: na Inglaterra vitoriana, o jovem conde Ciel Phantomhive resolve mistérios sombrios ao lado de Sebastian, seu mordomo perfeito — e demoníaco.",
         "lancamento": "2026-12-15", "aliases": ["black butler", "kuroshitsuji"]},
        {"titulo": "O Próximo Convidado Dispensa Apresentação, com David Letterman", "ano": "2018",
         "capa": "https://images.metahub.space/poster/small/tt7829834/img",
         "fundo": "https://images.metahub.space/background/medium/tt7829834/img",
         "imdb_id": "tt7829834", "tipo": "series",
         "sinopse": "7ª temporada do talk-show: David Letterman conversa com Matt Damon, Julia Roberts, Jimmy Kimmel e o alpinista Alex Honnold em entrevistas longas e cheias de histórias.",
         "lancamento": "2026-12-15", "aliases": ["my next guest needs no introduction", "david letterman"]},
        {"titulo": "Sheriff Country", "ano": "2025",
         "capa": "https://images.metahub.space/poster/small/tt32268630/img",
         "fundo": "https://images.metahub.space/background/medium/tt32268630/img",
         "imdb_id": "tt32268630", "tipo": "series",
         "sinopse": "2ª temporada da série policial derivada de Fire Country: a xerife Mickey Fox enfrenta crimes, conflitos familiares e segredos numa cidade pequena da Califórnia.",
         "lancamento": "2026-12-14", "aliases": ["sheriff country"]},
        {"titulo": "Amizade Colorida", "ano": "1981",
         "capa": "https://images.metahub.space/poster/small/tt0204762/img",
         "fundo": "https://images.metahub.space/background/medium/tt0204762/img",
         "imdb_id": "tt0204762", "tipo": "series",
         "sinopse": "Série clássica resgatada: Eduardo Lusceno, o Edu, fotógrafo freelancer e solteiro do Rio de Janeiro interpretado por Antonio Fagundes, vive romances e confusões na cidade maravilhosa.",
         "lancamento": "2026-12-14", "aliases": ["amizade colorida"]},
        {"titulo": "C.B. Strike: O Túmulo Veloz", "ano": "2017",
         "capa": "https://images.metahub.space/poster/small/tt4276618/img",
         "fundo": "https://images.metahub.space/background/medium/tt4276618/img",
         "imdb_id": "tt4276618", "tipo": "series",
         "sinopse": "Episódios finais da 5ª temporada: o detetive Cormoran Strike e Robin Ellacott encaram o caso mais perigoso da dupla, entre segredos do passado e uma investigação que pode custar tudo.",
         "lancamento": "2026-12-14", "aliases": ["c.b. strike", "cb strike", "strike"]},
        {"titulo": "CoComelon Lane", "ano": "2023",
         "capa": "https://images.metahub.space/poster/small/tt15040002/img",
         "fundo": "https://images.metahub.space/background/medium/tt15040002/img",
         "imdb_id": "tt15040002", "tipo": "series",
         "sinopse": "Nova temporada: JJ e os amigos vivem aventuras cheias de imaginação, aprendendo sobre sentimentos, amizade e os marcos da infância com músicas e histórias para os pequenos.",
         "lancamento": "2026-12-14", "aliases": ["cocomelon lane"]},
        {"titulo": "Cidade de Deus: A Luta Não Para", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt27535062/img",
         "fundo": "https://images.metahub.space/background/medium/tt27535062/img",
         "imdb_id": "tt27535062", "tipo": "series",
         "sinopse": "Episódio final da 2ª temporada: duas décadas depois do filme, Buscapé e os moradores da Cidade de Deus seguem enfrentando a violência, o poder e as escolhas que marcam a comunidade.",
         "lancamento": "2026-12-13", "aliases": ["city of god the fight rages on", "cidade de deus a luta nao para", "cidade de deus"]},
        {"titulo": "Garfield", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt40476444/img",
         "fundo": "https://images.metahub.space/background/medium/tt40476444/img",
         "imdb_id": "tt40476444", "tipo": "series",
         "sinopse": "O gato laranja mais preguiçoso e sarcástico dos quadrinhos está de volta em nova série animada. Garfield e Jon Arbuckle vivem agora na cidade grande, cercados de velhos conhecidos, novos personagens e muita lasanha.",
         "lancamento": "2026-12-11", "aliases": ["garfield"]},
        {"titulo": "Rauls", "ano": "2026",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/656/1640328.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/656/1640328.jpg",
         "imdb_id": "tt52075430", "tipo": "series",
         "sinopse": "Cansado de viver sem dinheiro e afundado nas dívidas da família, Gabriel se deixa seduzir pelos amigos golpistas, que aplicam golpes online e vivem no luxo.",
         "lancamento": "2026-12-09", "aliases": ["rauls"]},
    ],
    "novela": [
        {"titulo": "Rosa e Otília em Guerreiros do Sol", "ano": "2026",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/577/1444508.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/577/1444508.jpg",
         "imdb_id": "tt24019192", "tipo": "series",
         "sinopse": "Novelinha vertical do Globoplay, com cenas reeditadas de Guerreiros do Sol: no sertão nordestino dos anos 1930, Rosa se apaixona pelo cangaceiro Josué, enquanto a irmã Otília aprende a ler e descobre novos caminhos ao lado de Jânia. Com Isadora Cruz, Alice Carvalho, Thomás Aquino e Alinne Moraes. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-29", "aliases": ["rosa e otilia em guerreiros do sol", "rosa e otilia", "guerreiros do sol"]},
        {"titulo": "Totalmente Demais", "ano": "2015",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/33/83984.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/33/83984.jpg",
         "imdb_id": "tt5222314", "tipo": "series",
         "sinopse": "De volta à TV no Globoplay Novelas, às 20h05: Eliza, jovem do interior que fugiu para o Rio, é descoberta pelo agente Arthur e entra num concurso de modelos que muda a vida dela. Com Marina Ruy Barbosa, Fábio Assunção, Felipe Simas e Juliana Paes. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-28", "aliases": ["totalmente demais"]},
        {"titulo": "Deus Nos Acuda", "ano": "1992",
         "capa": "https://images.metahub.space/poster/small/tt0202726/img",
         "fundo": "https://images.metahub.space/background/medium/tt0202726/img",
         "imdb_id": "tt0202726", "tipo": "series",
         "sinopse": "Clássico de Silvio de Abreu que voltou completo, com os 178 capítulos: o anjo Celestina, vivido por Dercy Gonçalves, recebe a missão de tornar uma brasileira mais honesta e escolhe a golpista Maria Escandalosa, de Claudia Raia, que se apaixona por um milionário. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-21", "aliases": ["deus nos acuda"]},
        {"titulo": "Carminha de Avenida Brasil", "ano": "2026",
         "capa": "https://images.metahub.space/poster/small/tt2303077/img",
         "fundo": "https://images.metahub.space/background/medium/tt2303077/img",
         "imdb_id": "tt2303077", "tipo": "series",
         "sinopse": "Novelinha vertical da vilã mais marcante da TV brasileira: Carminha, interpretada por Adriana Esteves, volta em capítulos curtos com os embates de Avenida Brasil reeditados. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-15", "aliases": ["carminha de avenida brasil", "carminha", "avenida brasil"]},
        {"titulo": "Maria Mercedes", "ano": "1992",
         "capa": "https://images.metahub.space/poster/small/tt0163465/img",
         "fundo": "https://images.metahub.space/background/medium/tt0163465/img",
         "imdb_id": "tt0163465", "tipo": "series",
         "sinopse": "Clássico da Trilogia das Marias com Thalía: Mercedes, jovem pobre e batalhadora, vê a vida mudar ao se casar com um milionário e enfrentar a família dele. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-14", "aliases": ["maria mercedes"]},
        {"titulo": "Marimar", "ano": "1994",
         "capa": "https://images.metahub.space/poster/small/tt0130410/img",
         "fundo": "https://images.metahub.space/background/medium/tt0130410/img",
         "imdb_id": "tt0130410", "tipo": "series",
         "sinopse": "Clássico da Trilogia das Marias com Thalía: Marimar, jovem humilde da praia, se apaixona pelo herdeiro Sergio e volta transformada para enfrentar quem a humilhou. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-14", "aliases": ["marimar"]},
        {"titulo": "Maria do Bairro", "ano": "1995",
         "capa": "https://images.metahub.space/poster/small/tt0163464/img",
         "fundo": "https://images.metahub.space/background/medium/tt0163464/img",
         "imdb_id": "tt0163464", "tipo": "series",
         "sinopse": "Clássico da Trilogia das Marias com Thalía: Maria, catadora de lixo acolhida por uma família rica, enfrenta a vilã Soraya Montenegro numa história de amor e superação. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-14", "aliases": ["maria do bairro", "maria la del barrio"]},
        {"titulo": "Amor Amargo", "ano": "2024",
         "capa": "https://images.metahub.space/poster/small/tt33130940/img",
         "fundo": "https://images.metahub.space/background/medium/tt33130940/img",
         "imdb_id": "tt33130940", "tipo": "series",
         "sinopse": "Novela mexicana: Tomás e Gabriela descobrem segredos familiares depois de um acidente suspeito, numa trama de amor, vingança e revelações. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-14", "aliases": ["amor amargo"]},
        {"titulo": "Yabani: Coração Selvagem", "ano": "2023",
         "capa": "https://static.tvmaze.com/uploads/images/original_untouched/475/1188224.jpg",
         "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/475/1188224.jpg",
         "imdb_id": "tt28334633", "tipo": "series",
         "sinopse": "2ª temporada da novela turca: sequestrado ainda criança e criado nas ruas, Ali volta para a família rica 17 anos depois como Yaman e precisa se reinventar entre dois mundos. As melhores novelas você acompanha aqui na Netplay TV.",
         "lancamento": "2026-12-14", "aliases": ["yabani", "yabani coracao selvagem"]},
        {"titulo": "Ganhei um Amor de Natal", "ano": "2026",
         "capa": "https://thumb.wikimedia.org/wikipedia/pt/thumb/d/d6/Ganhei_um_Amor_de_Natal.jpeg/500px-Ganhei_um_Amor_de_Natal.jpeg",
         "fundo": "https://thumb.wikimedia.org/wikipedia/pt/thumb/d/d6/Ganhei_um_Amor_de_Natal.jpeg/500px-Ganhei_um_Amor_de_Natal.jpeg",
         "imdb_id": "", "tipo": "series",
         "sinopse": "Beatriz, executiva workaholic, descobre a traição do noivo às vésperas do Natal e se refugia na pousada da avó. No clima natalino, ela repensa a própria vida e descobre que o amor pode aparecer quando menos se espera.",
         "lancamento": "2026-12-01", "aliases": ["ganhei um amor de natal"]},
    ],
}

def _norm_titulo(txt):
    import unicodedata
    t = unicodedata.normalize("NFD", txt or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", t).strip()

def _recentes_do_tipo(tipo):
    chave = {"série": "serie", "series": "serie", "tv": "serie",
             "novelas": "novela"}.get(tipo, tipo)
    return [dict(it) for it in _LANCAMENTOS_RECENTES.get(chave, [])]

def _recentes_busca(tipo, q):
    qn = _norm_titulo(q)
    if not qn:
        return []
    out = []
    for it in _recentes_do_tipo(tipo):
        nomes = [_norm_titulo(it["titulo"])] + [_norm_titulo(a) for a in it.get("aliases", [])]
        if any(qn in n or n in qn for n in nomes):
            out.append(it)
    # Título exato primeiro (ex.: "Kung Fu Panda 2" não pode ficar
    # atrás de "Kung Fu Panda" só porque um contém o outro).
    out.sort(key=lambda it: 0 if qn in [_norm_titulo(it["titulo"])] +
             [_norm_titulo(a) for a in it.get("aliases", [])] else 1)
    return out

def _sem_aliases(itens):
    return [{k: v for k, v in it.items() if k != "aliases"} for it in itens]

@app.route("/api/buscar")
def buscar():
    """Busca mundial de filme/série/novela: capa, ano e sinopse.

    Uma fonte principal (Cinemeta) para os três tipos; TVMaze só
    complementa série/novela. Novela brasileira continua encontrável
    pelo título em português nas duas fontes mescladas.
    """
    tipo = (request.args.get("tipo") or "filme").lower()
    q = (request.args.get("q") or "").strip()
    if len(q) < 2:
        return jsonify({"resultados": []})
    kind = "series" if tipo in ("serie", "série", "series", "tv", "novela", "novelas") else "movie"
    principal, complemento = [], []
    try:
        principal = _cinemeta_busca(kind, q)
    except Exception:
        pass
    if kind == "series":
        try:
            complemento = _tvmaze_busca(q)
        except Exception:
            pass
    # Novela: título em português do TVMaze na frente quando ele acha;
    # filme/série: Cinemeta manda. Nada é removido, só ordenado.
    if tipo in ("novela", "novelas") and complemento:
        resultados = _mescla_conteudo(complemento, principal, q)
    else:
        resultados = _mescla_conteudo(principal, complemento, q)
    # Lançamentos recentes manuais na frente (título PT, capa e
    # sinopse em português), sem duplicar o mesmo título/IMDb.
    recentes = _recentes_busca(tipo, q)
    if recentes:
        chaves = {(_norm_titulo(it["titulo"]), it["ano"]) for it in recentes}
        ids = {it["imdb_id"] for it in recentes if it["imdb_id"]}
        resultados = _sem_aliases(recentes) + [
            it for it in resultados
            if (_norm_titulo(it["titulo"]), it["ano"]) not in chaves
            and it.get("imdb_id") not in ids]
    resp = jsonify({"resultados": resultados[:20], "fonte": "cinemeta+tvmaze" if complemento else "cinemeta"})
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/api/detalhes")
def detalhes():
    kind = "series" if (request.args.get("tipo") or "") in ("serie", "série", "series", "novela", "novelas") else "movie"
    imdb_id = (request.args.get("id") or "").strip()
    titulo = (request.args.get("titulo") or "").strip()
    if not imdb_id and not titulo:
        return jsonify({})
    # Lançamento recente manual: devolve capa/sinopse PT já conferidas.
    tipo_req = (request.args.get("tipo") or "").lower()
    for chave_tipo in (tipo_req, "filme", "serie", "novela"):
        for it in _recentes_do_tipo(chave_tipo):
            if (imdb_id and it["imdb_id"] == imdb_id) or \
               (titulo and _norm_titulo(titulo) in
                    [_norm_titulo(it["titulo"])] +
                    [_norm_titulo(a) for a in it.get("aliases", [])]):
                return jsonify({"titulo": it["titulo"], "ano": it["ano"],
                                "capa": it["capa"], "fundo": it["fundo"],
                                "sinopse": it["sinopse"], "generos": []})
    meta = {}
    if imdb_id:
        try:
            meta = fetch_json(f"https://v3-cinemeta.strem.io/meta/{kind}/{urllib.parse.quote(imdb_id)}.json").get("meta") or {}
        except Exception:
            meta = {}
    sinopse = _sem_html(meta.get("description"))
    # Complemento automático: série/novela sem sinopse (ou curta demais)
    # completa pelo TVMaze, sem trocar capa/título da fonte principal.
    if kind == "series" and len(sinopse) < 80 and (titulo or meta.get("name")):
        try:
            for it in _tvmaze_busca(titulo or meta.get("name")):
                if it["sinopse"] and (not meta.get("name") or
                                      it["titulo"].lower() in (titulo or meta["name"]).lower()
                                      or (titulo or meta["name"]).lower() in it["titulo"].lower()):
                    if len(it["sinopse"]) > len(sinopse):
                        sinopse = it["sinopse"]
                    break
        except Exception:
            pass
    return jsonify({
        "titulo": titulo or meta.get("name") or "",
        "ano": _ano_de(meta.get("releaseInfo") or meta.get("year") or meta.get("released")),
        "capa": meta.get("poster") or "",
        "fundo": meta.get("background") or "",
        "sinopse": sinopse,
        "generos": meta.get("genres") or meta.get("genre") or [],
    })

# ===== Top 10 da Semana (filmes/séries/novelas) =====
# Atualiza TODO DIA, igual Jogos do Dia: cada abertura busca a lista
# atual na fonte estável (Cinemeta principal + TVMaze novela BR).
# Cache é só rede de segurança (stale-if-error): se a fonte falhar
# naquele momento, mostra a última grade boa em vez de erro; no dia
# seguinte — e a cada abertura — busca de novo, nunca fica preso
# numa lista velha. Sem cache nenhum, cai para catálogos reserva e,
# em último caso, para a grade semente abaixo (última grade real
# conferida), para a tela nunca mostrar grade vazia/erro.
_TOP10_CACHE = {}
_TOP10_SEMENTE = {"filme": [{"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt32432428/img", "fundo": "https://images.metahub.space/background/medium/tt32432428/img", "imdb_id": "tt32432428", "lancamento": "2026-12-04", "sinopse": "Stranded in a crumbling New Jersey mall and cut off from the North Pole, Santa Claus is trapped dishing out violent justice to a ruthless Crime Lord and his henchmen overrunning the town's mall.", "tipo": "movie", "titulo": "Violent Night 2"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt36415529/img", "fundo": "https://images.metahub.space/background/medium/tt36415529/img", "imdb_id": "tt36415529", "lancamento": "2026-12-04", "sinopse": "Follows a musician from a family of musicians who returns to Los Angeles. A love letter to the music of the movies and the people who make it.", "tipo": "movie", "titulo": "Behemoth!"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt16995302/img", "fundo": "https://images.metahub.space/background/medium/tt16995302/img", "imdb_id": "tt16995302", "lancamento": "2026-12-02", "sinopse": "When Santa's magic bag is stolen, he turns to his naughty list to find Vance, a former thief, to help him get it back.", "tipo": "movie", "titulo": "The Man with the Bag"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt37267166/img", "fundo": "https://images.metahub.space/background/medium/tt37267166/img", "imdb_id": "tt37267166", "lancamento": "2026-11-27", "sinopse": "As cholera threatens to ravage the city of Paris in 1830, a hunchback hunted for medical experiments is caught between political turmoil and impossible love.", "tipo": "movie", "titulo": "The Hunchback, Soul of Paris"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt24818230/img", "fundo": "https://images.metahub.space/background/medium/tt24818230/img", "imdb_id": "tt24818230", "lancamento": "2026-11-26", "sinopse": "John Madden's remarkable journey-from a Super Bowl-winning partnership with Al Davis and the Raiders, to creating Madden NFL, and becoming one of the most iconic voices in football history.", "tipo": "movie", "titulo": "Madden"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt38077943/img", "fundo": "https://images.metahub.space/background/medium/tt38077943/img", "imdb_id": "tt38077943", "lancamento": "2026-11-25", "sinopse": "An awkward teen and her Type-A mother learn her peculiarities might be magical powers, transforming their lives and revealing a hidden magical realm.", "tipo": "movie", "titulo": "Hexed"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt32213169/img", "fundo": "https://images.metahub.space/background/medium/tt32213169/img", "imdb_id": "tt32213169", "lancamento": "2026-11-25", "sinopse": "A self-doubting kid who gets bullied learns to find his inner warrior with the help of his uncle, an elite Navy SEAL, who uses his training to guide the youth over the summer.", "tipo": "movie", "titulo": "Way of the Warrior Kid"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt34966140/img", "fundo": "https://images.metahub.space/background/medium/tt34966140/img", "imdb_id": "tt34966140", "lancamento": "2026-11-25", "sinopse": "A young man named Henry, son of Greg and Pam Focker, faces family chaos when he decides to marry a strong-willed woman who appears to be his complete mismatch.", "tipo": "movie", "titulo": "Focker-In-Law"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt39316936/img", "fundo": "https://images.metahub.space/background/medium/tt39316936/img", "imdb_id": "tt39316936", "lancamento": "2026-11-25", "sinopse": "Holiday travel chaos forces two competing coworkers to road-trip cross-country together, sparking an unexpected connection. A contemporary twist on Planes, Trains and Automobiles.", "tipo": "movie", "titulo": "Clashing Through the Snow"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt14413964/img", "fundo": "https://images.metahub.space/background/medium/tt14413964/img", "imdb_id": "tt14413964", "lancamento": "2026-11-20", "sinopse": "Blamed for magical mischief at the Royal Ball, stepsister Lilith turns her sister into a frog. She must work with Cinderella and a troll to save the kingdom and prove villains deserve happy endings too.", "tipo": "movie", "titulo": "Steps"}], "serie": [{"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt36475261/img", "fundo": "https://images.metahub.space/background/medium/tt36475261/img", "imdb_id": "tt36475261", "lancamento": "2026-12-03", "sinopse": "Elizabeth Bennet and wealthy landowner Fitzwilliam Darcy navigate pride and prejudice as obstacles in their complex relationship before finding love and marriage.", "tipo": "series", "titulo": "Pride and Prejudice"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt43613803/img", "fundo": "https://images.metahub.space/background/medium/tt43613803/img", "imdb_id": "tt43613803", "lancamento": "2026-11-26", "sinopse": "Follows humanity in a future relying on Transfloration technology, which transforms dying humans into plants to combat an oxygen shortage.", "tipo": "series", "titulo": "Fool Night"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt36843594/img", "fundo": "https://images.metahub.space/background/medium/tt36843594/img", "imdb_id": "tt36843594", "lancamento": "2026-11-23", "sinopse": "Follows four women at an archaeological dig in Greece, each facing different life challenges. When they discover a buried secret that could change history, they become entangled in a dangerous international conspiracy.", "tipo": "series", "titulo": "Dig"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt36786185/img", "fundo": "https://images.metahub.space/background/medium/tt36786185/img", "imdb_id": "tt36786185", "lancamento": "2026-11-19", "sinopse": "Follows the tumultuous romance between FTX co-founder Sam Bankman-Fried and his girlfriend Caroline Ellison. It depicts their ambitious attempts to revolutionize the financial system, leading to a $36 billion fraud.", "tipo": "series", "titulo": "The Altruists"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt32375763/img", "fundo": "https://images.metahub.space/background/medium/tt32375763/img", "imdb_id": "tt32375763", "lancamento": "2026-11-13", "sinopse": "Three intertwined timelines follow the planning and execution of a daring heist in Zurich and its aftermath as an FBI agent pursues a master criminal across Europe.", "tipo": "series", "titulo": "12 12 12"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt31842126/img", "fundo": "https://images.metahub.space/background/medium/tt31842126/img", "imdb_id": "tt31842126", "lancamento": "2026-11-12", "sinopse": "The Quinn sisters, Samantha and Charlotte, have spent the last twenty-eight years trying to piece together the lives that were fractured by a single night of violence.", "tipo": "series", "titulo": "The Good Daughter"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt8014982/img", "fundo": "https://images.metahub.space/background/medium/tt8014982/img", "imdb_id": "tt8014982", "lancamento": "2026-11-11", "sinopse": "A group of misbehaving Catholic school girls experience prophetic visions after a dance-team initiation goes wrong, triggering mass hysteria throughout their town.", "tipo": "series", "titulo": "The Body"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt15715850/img", "fundo": "https://images.metahub.space/background/medium/tt15715850/img", "imdb_id": "tt15715850", "lancamento": "2026-11-04", "sinopse": "Chronicles Ali's life, career highs/lows, triumphs/struggles in/out of ring. Explores his personal relationships as father, husband, brother, son, behind public persona. Depicts defining moments that shaped boxing legend's iconic ...", "tipo": "series", "titulo": "The Greatest"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt43681696/img", "fundo": "https://images.metahub.space/background/medium/tt43681696/img", "imdb_id": "tt43681696", "lancamento": "2026-11-04", "sinopse": "Explores the 2005 disappearance of 18-year-old Natalee Holloway during a graduation trip to Aruba and her mother Beth's two-decade search for answers and justice.", "tipo": "series", "titulo": "Taken: Natalee Holloway"}, {"ano": "2026", "capa": "https://images.metahub.space/poster/small/tt26598805/img", "fundo": "https://images.metahub.space/background/medium/tt26598805/img", "imdb_id": "tt26598805", "lancamento": "2026-10-30", "sinopse": "Ex-soldier Jonah Lynn leaves Philadelphia for a quiet life. When serial killer Jurek Walter threatens his new home and family, Jonah must protect them, even as he sends his FBI agent daughter Saga to track the killer's last victim.", "tipo": "series", "titulo": "Nocturne"}], "novela": [{"ano": "2026", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/626/1565297.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/626/1565297.jpg", "imdb_id": "", "lancamento": "2026-05-18", "sinopse": "Adriana is Arthur Brandão's physiotherapist. Arthur proposes to her so he can pass on his inheritance, and he dies that same day. Adriana is convicted of a crime she didn't commit.", "tipo": "series", "titulo": "Quem Ama Cuida"}, {"ano": "2025", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/593/1483464.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/593/1483464.jpg", "imdb_id": "tt38591370", "lancamento": "2025-10-20", "sinopse": "It tells the story of Gerluce, a woman of the people, who did everything to prevent her teenage daughter from repeating the fate of her mother and grandmother, Lígia. But when her heiress becomes pregnant, the young woman is capable of a desperate act.", "tipo": "series", "titulo": "Três Graças"}, {"ano": "2025", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/561/1402651.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/561/1402651.jpg", "imdb_id": "tt29894217", "lancamento": "2025-03-31", "sinopse": "Raquel, a hard-working woman who works as a tour guide in Foz do Iguaçu, Paraná. She believes that it is possible to succeed in life with dignity. On the other hand, her daughter, Maria de Fátima, a young woman uninterested in the routine of the quiet city of Paraná, dreams of becoming a digital influencer and getting rich at any cost.", "tipo": "series", "titulo": "Vale Tudo"}, {"ano": "2025", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/553/1384795.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/553/1384795.jpg", "imdb_id": "tt29519538", "lancamento": "2025-01-27", "sinopse": "More than 100 years ago, Sacadura Cabral and Gago Coutinho revolutionized air navigation technology by making the first South Atlantic connection between March 30 and June 17, 1922, connecting Lisbon to Rio de Janeiro. We follow Portuguese aviation pioneers Gago Coutinho and Sacadura Cabral in their fearless race to cross the South Atlantic, driven by a strong spirit of adventure, challenging the limits of human endeavour as they navigated unknown skies. His scientific achievements and innovations in astronomical navigation revealed the way to other planets in the universe.", "tipo": "series", "titulo": "A Travessia"}, {"ano": "2024", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/534/1335544.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/534/1335544.jpg", "imdb_id": "tt29894090", "lancamento": "2024-09-09", "sinopse": "In the paradisical setting of Angra dos Reis, two women have their destinies intertwined in a game of love, power and obsession, which changes the trajectory of their lives forever.", "tipo": "series", "titulo": "Mania de Você"}, {"ano": "2024", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/577/1444297.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/577/1444297.jpg", "imdb_id": "tt29893924", "lancamento": "2024-03-04", "sinopse": "To receive their grandmother's inheritance, five siblings will have the mission of living together and starting a profitable business. Amid joys, adventures, and conflicts, they will discover that family is everything.", "tipo": "series", "titulo": "Família é Tudo"}, {"ano": "2024", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/532/1332274.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/532/1332274.jpg", "imdb_id": "tt29259067", "lancamento": "2024-01-22", "sinopse": "A man without possessions and alone in the world establishes his destiny at the foot of a jequitibá tree. With nature as his witness, he is reborn and makes a pact that will accompany him throughout his life.", "tipo": "series", "titulo": "Renascer"}, {"ano": "2023", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/483/1207649.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/483/1207649.jpg", "imdb_id": "tt23950448", "lancamento": "2023-05-08", "sinopse": "Brave Aline sets off on a journey to defend her legacy and build a better future for herself and her family. After her husband's murder during an attempted invasion of the land where they live, the teacher becomes an agricultural producer, without ever having planted a seed, facing everything and everyone to make her new dream come true.", "tipo": "series", "titulo": "Terra e Paixão"}, {"ano": "2023", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/478/1195394.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/478/1195394.jpg", "imdb_id": "tt23943146", "lancamento": "2023-03-20", "sinopse": "A story about love and its different manifestations, told through little Marcelino in search of his biggest dream: to meet his mother. Inspired by the book \"Miracle of Marcelino\", the plot takes place in the 1940s.", "tipo": "series", "titulo": "Amor Perfeito"}, {"ano": "2023", "capa": "https://static.tvmaze.com/uploads/images/original_untouched/486/1216402.jpg", "fundo": "https://static.tvmaze.com/uploads/images/original_untouched/486/1216402.jpg", "imdb_id": "tt23943068", "lancamento": "2023-01-16", "sinopse": "", "tipo": "series", "titulo": "Vai na Fé"}]}
_NOVELAS_TITULOS = ["Quem Ama Cuida", "Três Graças", "Dona de Mim",
    "Vale Tudo", "Garota do Momento", "Mania de Você", "Volta por Cima",
    "Família é Tudo", "Renascer", "No Rancho Fundo", "Terra e Paixão",
    "Amor Perfeito", "Vai na Fé", "Travessia", "Pantanal", "Reis"]

def _top10_cache_path():
    return os.path.join(DATA_DIR, "top10-cache.json")

def _top10_cache_ler(tipo):
    if tipo in _TOP10_CACHE:
        return _TOP10_CACHE[tipo]
    try:
        with open(_top10_cache_path(), encoding="utf-8") as f:
            dados = json.load(f)
        if isinstance(dados, dict) and dados.get(tipo):
            _TOP10_CACHE[tipo] = dados[tipo]
            return dados[tipo]
    except Exception:
        pass
    return None

def _top10_cache_salvar(tipo, grade):
    _TOP10_CACHE[tipo] = grade
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        dados = {}
        try:
            with open(_top10_cache_path(), encoding="utf-8") as f:
                dados = json.load(f) or {}
        except Exception:
            dados = {}
        dados[tipo] = grade
        with open(_top10_cache_path(), "w", encoding="utf-8") as f:
            json.dump(dados, f, ensure_ascii=False)
    except Exception:
        pass

def _cinemeta_catalogo(kind, catalogo):
    metas = fetch_json(
        f"https://v3-cinemeta.strem.io/catalog/{kind}/{catalogo}.json",
        tentativas=2, timeout=10).get("metas") or []
    return [(_item_conteudo(m.get("name"), m.get("releaseInfo") or m.get("year"),
                            m.get("poster"), m.get("background"),
                            m.get("imdb_id") or m.get("id"), kind,
                            m.get("description"), (m.get("released") or "")[:10]),
             (m.get("country") or "")) for m in metas if m.get("name")]

def _ordenar_lancamentos(pares, hoje):
    def ordem(par):
        it = par[0]
        try:
            d = datetime.date.fromisoformat(it["lancamento"]) if it["lancamento"] else None
        except Exception:
            d = None
        if d and d <= hoje:
            return (0, -d.toordinal())
        if d:
            return (1, d.toordinal())
        return (2, -(int(it["ano"]) if str(it["ano"]).isdigit() else 0))
    return sorted(pares, key=ordem)

def _grade_novelas(hoje):
    """Top novelas: grade brasileira atual do TVMaze na frente e
    novelas brasileiras recentes buscadas ao vivo na mesma fonte
    (só português/rede brasileira), mais recente primeiro."""
    from concurrent.futures import ThreadPoolExecutor as _Pool
    def _grade(dia_grade):
        try:
            return fetch_json(
                f"https://api.tvmaze.com/schedule?country=BR&date={dia_grade.isoformat()}",
                tentativas=1, timeout=8)
        except Exception:
            return []
    def _busca(titulo):
        try:
            return fetch_json("https://api.tvmaze.com/search/shows?q=" +
                              urllib.parse.quote(titulo), tentativas=1, timeout=8)
        except Exception:
            return []
    dias = [hoje - datetime.timedelta(days=i) for i in range(7)]
    with _Pool(max_workers=8) as pool:
        grades = list(pool.map(_grade, dias))
        buscas = list(pool.map(_busca, _NOVELAS_TITULOS))
    no_ar, recentes = [], []
    def _add(lista, sh):
        img = (sh.get("image") or {}).get("original") or (sh.get("image") or {}).get("medium") or ""
        if not sh.get("name") or not img:
            return
        ext = sh.get("externals") or {}
        lista.append(_item_conteudo(sh.get("name"), sh.get("premiered"), img, img,
                                    ext.get("imdb") or "", "series",
                                    sh.get("summary"), sh.get("premiered")))
    for grade in grades:
        for ep in grade or []:
            sh = ep.get("show") or {}
            if (sh.get("type") or "") == "Scripted":
                _add(no_ar, sh)
    for resultado in buscas:
        candidatos = []
        for item in resultado or []:
            sh = item.get("show") or {}
            rede = ((sh.get("network") or {}).get("country") or {}).get("code") or ""
            if (sh.get("language") or "") == "Portuguese" or rede == "BR":
                candidatos.append(sh)
        if candidatos:
            candidatos.sort(key=lambda s: s.get("premiered") or "", reverse=True)
            _add(recentes, candidatos[0])
    recentes.sort(key=lambda it: it["lancamento"] or "", reverse=True)
    mesclados = _mescla_conteudo(no_ar + recentes, [])
    # _mescla ordena por ano; recoloca no ar primeiro e recente depois.
    posicao = {}
    for i, it in enumerate(no_ar + recentes):
        posicao.setdefault(it["titulo"].lower(), i)
    mesclados.sort(key=lambda it: posicao.get(it["titulo"].lower(), 999))
    return mesclados

def _grade_top10(tipo, hoje):
    """Busca a grade atual do dia; levanta exceção se vier vazia."""
    kind = "series" if tipo in ("serie", "série", "series", "tv", "novela", "novelas") else "movie"
    if tipo in ("novela", "novelas"):
        grade = _grade_novelas(hoje)
        if len(grade) >= 10:
            return grade[:10], "tvmaze-novelas-br"
        # Completa com lançamentos brasileiros da fonte principal.
        try:
            pares = _cinemeta_catalogo("series", "year")
            br = [it for it, pais in pares
                  if "brazil" in pais.lower() or "brasil" in pais.lower()]
            grade = _mescla_conteudo(grade, br)
        except Exception:
            pass
        if grade:
            return grade[:10], "tvmaze-novelas-br"
        raise RuntimeError("grade de novelas vazia")
    pares = []
    ultimo_erro = None
    for catalogo in ("year", "top", "imdbRating"):
        try:
            pares = _cinemeta_catalogo(kind, catalogo)
        except Exception as e:
            ultimo_erro = e
            pares = []
        if pares:
            break
    if not pares:
        raise ultimo_erro or RuntimeError("catálogo vazio")
    ordenados = _ordenar_lancamentos(pares, hoje)
    grade = _mescla_conteudo([it for it, _ in ordenados], [])
    # Mantém a ordem de lançamento (mais recente primeiro).
    posicao = {}
    for i, (it, _) in enumerate(ordenados):
        posicao.setdefault(it["titulo"].lower(), i)
    grade.sort(key=lambda it: posicao.get(it["titulo"].lower(), 999))
    grade = [it for it in grade if it["capa"]] or grade
    if not grade:
        raise RuntimeError("grade vazia")
    return grade[:10], "cinemeta-year"

@app.route("/api/lancamentos")
def lancamentos():
    """Top 10 da Semana por tipo, atualizado todo dia igual Jogos
    do Dia: busca a lista atual a cada abertura; cache/fallback só
    para nunca mostrar erro se a fonte falhar naquele momento."""
    tipo = (request.args.get("tipo") or "filme").lower()
    if tipo not in ("filme", "serie", "série", "novela"):
        tipo = "filme"
    chave = "serie" if tipo == "série" else tipo
    hoje = datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=-3))).date()
    recentes = _sem_aliases(_recentes_do_tipo(chave))
    def _com_recentes(grade):
        chaves = {(_norm_titulo(it["titulo"]), it["ano"]) for it in recentes}
        ids = {it["imdb_id"] for it in recentes if it["imdb_id"]}
        resto = [it for it in grade
                 if (_norm_titulo(it["titulo"]), it["ano"]) not in chaves
                 and it.get("imdb_id") not in ids]
        return (recentes + resto)[:10]
    try:
        grade, fonte = _grade_top10(chave, hoje)
        grade = _com_recentes(grade)
        _top10_cache_salvar(chave, {"data": hoje.isoformat(),
                                    "resultados": grade, "fonte": fonte})
        resp = jsonify({"resultados": grade, "fonte": fonte,
                        "data": hoje.isoformat(), "atualizado": True})
    except Exception:
        cache = _top10_cache_ler(chave)
        if cache and cache.get("resultados"):
            resp = jsonify({"resultados": _com_recentes(cache["resultados"]),
                            "fonte": (cache.get("fonte") or "cache") + "+cache",
                            "data": cache.get("data") or "",
                            "atualizado": cache.get("data") == hoje.isoformat()})
        elif _TOP10_SEMENTE.get(chave):
            resp = jsonify({"resultados": _com_recentes(_TOP10_SEMENTE[chave]),
                            "fonte": "semente", "data": "",
                            "atualizado": False})
        else:
            resp = jsonify({"resultados": [], "fonte": "indisponivel",
                            "data": hoje.isoformat(), "atualizado": False})
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/api/traduzir")
def traduzir():
    texto = (request.args.get("texto") or "").strip()
    if not texto:
        return jsonify({"texto": ""})
    # Traduz em pedaços por frase para sinopse longa nunca ser cortada.
    pedacos, atual = [], ""
    for frase in re.split(r"(?<=[.!?])\s+", texto):
        if len(atual) + len(frase) + 1 > 1800 and atual:
            pedacos.append(atual); atual = frase
        else:
            atual = (atual + " " + frase).strip()
    if atual:
        pedacos.append(atual)
    traduzidos = []
    for pedaco in pedacos:
        traduzidos.append(_traduzir_pedaco(pedaco))
    return jsonify({"texto": " ".join(traduzidos).strip()})

def _traduzir_pedaco(texto):
    # 1) Google Translate (endpoint público)
    try:
        url = "https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=pt-BR&dt=t&q=" + urllib.parse.quote(texto[:4500])
        data = fetch_json(url)
        traduzido = "".join(seg[0] for seg in (data[0] or []) if seg and seg[0])
        if traduzido and traduzido.strip().lower() != texto.strip().lower():
            return traduzido
    except Exception:
        pass
    # 2) deep-translator
    try:
        from deep_translator import GoogleTranslator
        traduzido = GoogleTranslator(source="auto", target="pt").translate(texto[:4500])
        if traduzido and traduzido.strip().lower() != texto.strip().lower():
            return traduzido
    except Exception:
        pass
    # 3) MyMemory
    try:
        url = "https://api.mymemory.translated.net/get?langpair=en|pt-BR&q=" + urllib.parse.quote(texto[:500])
        data = fetch_json(url)
        traduzido = ((data.get("responseData") or {}).get("translatedText") or "")
        if traduzido and "MYMEMORY WARNING" not in traduzido and len(texto) <= 500:
            return traduzido
    except Exception:
        pass
    return texto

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
    BRT = datetime.timezone(datetime.timedelta(hours=-3))
    # Virada de dia pelo horário de Brasília, nunca pelo relógio do
    # servidor: cada abertura busca o dia atual, sem cache velho.
    dia = (request.args.get("dia") or request.args.get("d")
           or datetime.datetime.now(BRT).date().isoformat()).strip()
    try:
        dia = datetime.date.fromisoformat(dia).isoformat()
    except Exception:
        dia = datetime.datetime.now(BRT).date().isoformat()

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
        (r"onefootball", "OneFootball"),
        (r"uol\s*play", "UOL Play"), (r"uol\s*esporte", "UOL Esporte"),
        (r"canal\s*uol", "Canal UOL"), (r"youtube", "YouTube"),
        (r"n\s*sports|nsports", "N Sports"), (r"xsports", "XSports"),
        (r"sportynet", "SportyNet"), (r"cnn\s*esportes", "CNN Esportes"),
        (r"jovem\s*pan", "Jovem Pan Esportes"), (r"rom[aá]rio\s*tv", "Romário TV"),
        (r"canal\s*gol", "Canal GOL Brasil"), (r"tv\s*fpf|fpf\s*tv", "TV FPF"), (r"link\s*alviverde", "Link Alviverde"),
        (r"itatiaia", "Itatiaia Esporte"), (r"german\s*football", "German Football"),
        (r"tv\s*brasil", "TV Brasil"), (r"cultura", "TV Cultura"),
        (r"93\s*sports", "93 Sports"),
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
        ("copinha feminina", "TV Brasil, Record News e CazéTV"),
        ("copinha f", "TV Brasil, Record News e CazéTV"),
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
        ("women's champions league", "ESPN e Disney+"),
        ("womens champions league", "ESPN e Disney+"),
        ("champions league feminina", "ESPN e Disney+"),
        ("champions league", "SBT, TNT e HBO Max"),
        ("liga europa", "CazéTV"), ("europa league", "CazéTV"),
        ("conference league", "CazéTV"),
        ("league one", "ESPN 4 e Disney+"), ("efl championship", "ESPN e Disney+"),
        ("brasileir", "Globo, sportv, Premiere e CazéTV"),
        ("copa do brasil", "Globo, sportv, Premiere e Prime Video"),
        ("libertadores", "Globo, ESPN, Disney+ e Paramount+"),
        ("sul-americana", "SBT, ESPN, Disney+ e Paramount+"),
        ("sudamericana", "SBT, ESPN, Disney+ e Paramount+"),
        ("premier league", "ESPN e Disney+"), ("la liga", "ESPN, Disney+ e CazéTV"),
        ("serie a", "ESPN e Disney+"), ("italiano", "ESPN e Disney+"),
        ("bundesliga", "sportv, SportyNet e OneFootball"),
        ("ligue 1", "CazéTV, Disney+ e CNN Esportes"), ("português", "ESPN e Disney+"),
        ("holandês", "Disney+"), ("eredivisie", "Disney+"),
        ("argentino", "ESPN e Disney+"), ("argentine lpf", "ESPN e Disney+"),
        ("liga profesional argentina", "ESPN e Disney+"), ("mexicano", "Disney+"),
        ("saudi", "Canal GOAT, BandSports e XSports"), ("arábia", "Canal GOAT, BandSports e XSports"),
        ("arabia", "Canal GOAT, BandSports e XSports"), ("mls", "Apple TV+"),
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
        # Base brasileira CBF (Supercopa Sub-17/Sub-20): só sportv,
        # nunca o mapa da Supercopa profissional (Iza, 2026-12-11).
        if "supercopa" in l and any(k in l for k in ("sub-20", "sub 20", "sub-17", "sub 17", "s20", "s17")):
            return "sportv"
        # Supercopa de outro país não herda canal da brasileira.
        if "supercopa" in l and not (p in ("brasil", "brazil") or "brasil" in l or "brazil" in l):
            return ""
        # Champions de outro continente não herda o canal da europeia
        # (CAF Champions League não é SBT/TNT/HBO Max).
        if "champions league" in l and any(k in l for k in ("caf", "afc", "asia", "ásia", "africa", "áfrica")):
            return ""
        # Categorias de base/reserva não herdam canal do profissional.
        if any(k in l for k in ("u17", "u18", "u20", "u21", "u23", "sub-17", "sub-20",
                                "premier league 2", "primavera", "academy", "youth")):
            return ""
        # Eredivisie feminina holandesa não herda o Disney+ da masculina.
        if "eredivisie" in l and any(k in l for k in ("vrouwen", "women", "femin")):
            return ""
        if "frauen" in l or "feminino" in l and "bundesliga" in l:
            return "DAZN" if "bundesliga" in l else ""
        # Estadual feminino não herda canal do estadual masculino
        # (ex.: Gaúcho Feminino não é Globo/sportv/Premiere do Gauchão
        # masculino); só os femininos com canal próprio no mapa abaixo.
        if ("feminino" in l or "feminina" in l) and not any(
                k in l for k in ("paulista", "paulistão", "copinha",
                                 "libertadores", "brasileir")):
            return ""
        if "2. bundesliga" in l:
            return "OneFootball, Jovem Pan Esportes e Romário TV"
        if "3. liga" in l:
            return "OneFootball e German Football"
        if ("série c" in l or "serie c" in l or "série d" in l or "serie d" in l) \
                and not (p in ("brasil", "brazil") or "brasil" in l or "brazilian" in l):
            return ""
        if any(k in l for k in ("northern premier", "southern league", "isthmian")):
            return ""
        # Egípcio: "Egyptian Premier League" não é a Premier League inglesa;
        # sem canal confirmado pela fonte, fica sem canal.
        if "egypt" in l or "egito" in l or "egípcio" in l or "egito" in p or "egypt" in p:
            return ""
        # Nome de liga repetido em vários países NÃO herda canal de outro
        # país (Iza, 2026-12-10): Premier League de Botsuana/Egito não é a
        # inglesa. Sem país confirmado da liga certa, fica sem canal; a
        # mesclagem com outra fonte que confirme o país completa depois.
        if "premier league" in l:
            if "saudi" in l or "arábia" in p or "arabia" in p:
                return "Canal GOAT, BandSports e XSports" if "women" not in l else ""
            if "women" in l:
                return ""
            if "english" in l or p in ("inglaterra", "england"):
                return "ESPN e Disney+"
            return ""
        if "la liga" in l and not ("spanish" in l or "espanha" in l or "spain" in l
                                   or p in ("espanha", "spain")):
            return ""
        if "serie a" in l and not ("ital" in l or p in ("itália", "italia", "italy")):
            return ""
        if "bundesliga" in l and not ("german" in l or "alem" in l
                                      or p in ("alemanha", "germany")):
            return ""
        if "ligue 1" in l and not ("french" in l or "franc" in l
                                   or any(x in p for x in ("fran", "france"))):
            return ""
        if any(k in l for k in ("championship", "league one", "league two")) \
                and not ("english" in l or "efl" in l or "inglaterra" in l or p in ("inglaterra", "england")):
            return ""
        if "champions league" in l and ("afc" in l or "asia" in l or "ásia" in l):
            return ""
        if "conference" in l and "conference league" not in l:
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
              ("freiburgo", "freiburg"), ("munique", "munich"), ("londres", "london"), ("al-hazm", "al hazem"), ("hazm", "hazem"),
              ("qadisiyah", "qadsiah"), ("ittifaq", "ettifaq"),
              ("esperance sportive", "es"), ("atletico petroleos", "petro"),
              ("johor darul ta'zim", "johor darul tazim"),
              ("sabah football club", "sabah"), ("sabah fa", "sabah"),
              ("psg", "paris saint germain"), ("st-p", "saint pierre"),
              ("under 18", "u18"), ("under 20", "u20"), ("under 21", "u21")]
    def tokens_time(nome):
        txt = sem_acento(nome)
        for de, para in _alias:
            txt = txt.replace(de, para)
        toks = {t for t in re.split(r"[^a-z0-9]+", txt) if t and t not in _lixo}
        toks.discard("u17"); toks.discard("sub17"); toks.discard("sub")
        toks -= {"u18", "u20", "u21", "u23", "academy", "under"}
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
        return bool(re.search(r"women|feminino|feminina|femenil|frauen|paulistao f\b|liga f\b|womens|ncaaw|\bwsl\b|maria bonita|copa de la reina|premiere ligue", txt))
    _top = ["brasil", "brazil", "brasileir", "copa do brasil", "libertadores",
            "intercontinental", "mundial de clubes",
            "sul-americana", "sudamericana", "feminino", "paulistao", "paulista",
            "carioca", "mineiro", "gaucho", "baiano", "pernambucano", "cearense",
            "goiano", "paranaense", "catarinense", "sergipano", "copinha",
            "maria bonita", "carabao", "copa del rey", "copa do rei",
            "coppa italia", "copa da italia",
            "taca dos campeoes da america", "europa league", "liga europa",
            "conference", "champions league", "la liga",
            "serie a", "bundesliga", "ligue 1", "primeira liga", "mls",
            "copa do mundo", "world cup", "selecao brasileira",
            "espanhol", "championship", "women's super league",
            "coupe de france", "trofeo de campeones", "turkish super lig",
            "belgian pro league", "greek super league", "eredivisie",
            "copa de la reina", "premiere ligue", "frauen-bundesliga",
            "super cup", "spfl premiership", "portugues", "despedida",
            "supercopa"]
    def eh_destaque(item):
        txt = sem_acento(" ".join([item.get("liga") or "", item.get("pais") or ""]))
        # Base/reserva não é destaque do profissional (U18 inglês
        # não fica na frente da Premier League de verdade).
        if any(k in txt for k in ("u17", "u18", "u20", "u21", "u23",
                                  "premier league 2", "primavera", "academy")) \
                and not any(k in txt for k in ("supercopa", "copinha", "maria bonita")):
            return False
        # Liga homônima de outro país/divisão menor não é destaque:
        # Northern Premier League, Championship escocês/norte-irlandês,
        # Ligue 1 argelina/beninense e Série A de outro país ficam fora.
        if any(k in txt for k in ("northern premier", "southern league",
                                  "isthmian", "vrouwen eredivisie")):
            return False
        if "championship" in txt and "efl" not in txt:
            return False
        if "ligue 1" in txt and not any(k in txt for k in ("franca", "france", "french")):
            return False
        if "serie a" in txt and not any(k in txt for k in ("italia", "italy", "italian")):
            return False
        if "bundesliga" in txt and not any(k in txt for k in ("alemanha", "germany", "german")):
            return False
        # Premier League de outro país (Quênia, Egito, Jamaica) não é
        # destaque: só a inglesa.
        if "premier league" in txt:
            return ("english premier league" in txt
                    or ("inglaterra" in txt or "england" in txt))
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
        _liga_low = (item.get("liga") or "").lower()
        if (any(k in _liga_low for k in ("u17", "u18", "u20", "u21", "u23",
                                             "premier league 2", "primavera"))
                and "supercopa" not in _liga_low):
            item["onde_assistir"] = ""  # canal da fonte é de outro país/categoria
        item["onde_assistir"] = junta_canais(item.get("onde_assistir") or "",
                                             mapa_canais(item.get("liga"), item.get("pais")))
        for atual in eventos:
            # Feminino e masculino do mesmo clube, no mesmo horário,
            # são jogos diferentes (ex.: Liverpool x Crystal Palace
            # feminino e Sunderland x Crystal Palace masculino, 11h
            # de 20/12/2026): nunca fundir os dois.
            if eh_feminino(atual) != eh_feminino(item):
                continue
            par_igual = ((mesmo_time(atual["casa"], item["casa"]) and mesmo_time(atual["fora"], item["fora"]))
                         or (mesmo_time(atual["casa"], item["fora"]) and mesmo_time(atual["fora"], item["casa"])))
            if not par_igual:
                # Fontes traduzem nomes (Freiburgo/Freiburg, Espanha/Spain):
                # mesmo horário + um dos times igual = mesma partida.
                outro_tmp = parse_hora(atual.get("hora"))
                # Só mesmo lado: Dundee x St. Mirren e Falkirk x
                # Dundee United (26/12, mesmo horário) são jogos
                # diferentes, embora "Dundee" seja subconjunto de
                # "Dundee United" no lado oposto.
                um_igual = (mesmo_time(atual["casa"], item["casa"])
                            or mesmo_time(atual["fora"], item["fora"]))
                if not (quando and outro_tmp and abs((quando - outro_tmp).total_seconds()) <= 300 and um_igual):
                    continue
            outro = parse_hora(atual.get("hora"))
            if quando and outro and abs((quando - outro).total_seconds()) > 3 * 3600:
                continue
            atual["onde_assistir"] = junta_canais(atual.get("onde_assistir") or "",
                                                  item.get("onde_assistir") or "")
            # Escudo completa de outra fonte, do lado certo do time mesmo
            # quando a fonte inverteu mando de campo.
            invertido = (mesmo_time(atual["casa"], item["fora"])
                         and mesmo_time(atual["fora"], item["casa"])
                         and not (mesmo_time(atual["casa"], item["casa"])
                                  and mesmo_time(atual["fora"], item["fora"])))
            if not atual.get("escudo_casa"):
                atual["escudo_casa"] = item.get("escudo_fora" if invertido else "escudo_casa") or ""
            if not atual.get("escudo_fora"):
                atual["escudo_fora"] = item.get("escudo_casa" if invertido else "escudo_fora") or ""
            for campo in ("pais", "status"):
                if not atual.get(campo) and item.get(campo):
                    atual[campo] = item[campo]
            if (not atual.get("liga") or atual["liga"] == "Futebol") and item.get("liga"):
                atual["liga"] = item["liga"]
            return
        eventos.append(item)

    ymd = dia.replace("-", "")
    espn_slugs = ["all", "bra.1", "bra.2", "bra.3", "bra.4", "bra.copa_do_brazil",
                  "bra.copa_do_nordeste", "bra.supercopa_do_brazil",
                  "bra.copa_do_brazil_u20", "bra.camp.paulista",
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
                "escudo_casa": ("https://lsm-static-prod.livescore.com/medium/" + t1["Img"]) if t1.get("Img") else "",
                "escudo_fora": ("https://lsm-static-prod.livescore.com/medium/" + t2["Img"]) if t2.get("Img") else "",
                "onde_assistir": "", "status": "",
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

    # Jogos brasileiros confirmados que as fontes internacionais não
    # listam (ponto cego): finais de base da CBF (Iza, 2026-12-11 —
    # sem isto o Vasco nem aparecia para gerar banner; tabela oficial
    # CBF, transmissão sportv) e, na conferência de 2026-12-12, a
    # final da Copinha Feminina (FPF: TV Brasil, Record News e
    # CazéTV), a final do Sergipano Feminino (93 Sports no YouTube)
    # e Cruzeiro x Flamengo Master (BandSports). Canal só o
    # confirmado de cada competição. Se uma fonte passar a listar,
    # a deduplicação mescla e mantém um jogo só.
    _jogos_confirmados_br = [
        ("2026-12-11", "Vasco da Gama", "Atlético Mineiro",
         "Supercopa do Brasil Sub-20", "2026-12-11T23:00:00Z", "sportv"),
        ("2026-12-12", "Falcon", "Juventude de Estância",
         "Campeonato Sergipano Feminino", "2026-12-12T18:00:00Z",
         "93 Sports e YouTube"),
        ("2026-12-12", "Ferroviária", "Fluminense",
         "Copinha Feminina", "2026-12-12T20:00:00Z",
         "TV Brasil, Record News e CazéTV"),
        ("2026-12-12", "Cruzeiro", "Flamengo",
         "Taça dos Campeões da América Master", "2026-12-12T20:00:00Z",
         "BandSports"),
        ("2026-12-13", "Grêmio", "Internacional",
         "Campeonato Gaúcho Feminino", "2026-12-13T13:00:00Z",
         "YouTube"),
        ("2026-12-14", "Sport Recife", "CRB",
         "Copa Maria Bonita Feminino", "2026-12-14T18:45:00Z",
         "Globo, Canal GOL Brasil, Canal GOAT e YouTube"),
        ("2026-12-15", "Corinthians", "Athletico Paranaense",
         "Supercopa do Brasil Sub-17", "2026-12-15T23:00:00Z", "sportv"),
        ("2026-12-15", "ABC", "Juventude-SE",
         "Copa Maria Bonita Feminino", "2026-12-15T18:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT"),
        ("2026-12-15", "Sampaio Corrêa", "Piripiri",
         "Copa Maria Bonita Feminino", "2026-12-15T23:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT"),
        ("2026-12-16", "CRB", "Mixto-PB",
         "Copa Maria Bonita Feminino", "2026-12-16T18:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT"),
        ("2026-12-17", "Piripiri", "Vitória",
         "Copa Maria Bonita Feminino", "2026-12-17T18:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT"),
        ("2026-12-17", "Ceará", "ABC/União",
         "Copa Maria Bonita Feminino", "2026-12-17T23:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT"),
        ("2026-12-17", "Al Shamal", "Shabab Al Ahli",
         "Qatar Super Cup", "2026-12-17T16:00:00Z",
         "UOL Play e YouTube", ""),
        # 2026-12-18: Copa Maria Bonita (Sport Recife), Supercopa
        # Catar-Emirados (UOL) e Campeonato Português Feminino, que
        # as fontes internacionais não listaram. País só quando os
        # dois times são do mesmo país, para a busca de escudo não
        # rejeitar o visitante de confronto entre países.
        ("2026-12-18", "Mixto-PB", "Sport Recife",
         "Copa Maria Bonita Feminino", "2026-12-18T18:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT", "Brasil"),
        ("2026-12-18", "Al Ain", "Al Sadd",
         "Supercopa Catar-Emirados Árabes Unidos", "2026-12-18T16:00:00Z",
         "UOL Play, UOL Esporte e YouTube", ""),
        ("2026-12-18", "Torreense", "Porto",
         "Campeonato Português Feminino", "2026-12-18T20:00:00Z",
         "", "Portugal"),
        # 2026-12-19: Copa Maria Bonita (Vitória x Sampaio Corrêa
        # 15h e Juventude-SE x Ceará 20h), que as fontes
        # internacionais não listaram. ABC x Retrô foi amistoso de
        # portões fechados em 18/12, não entra hoje.
        ("2026-12-19", "Vitória", "Sampaio Corrêa",
         "Copa Maria Bonita Feminino", "2026-12-19T18:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT", "Brasil"),
        ("2026-12-19", "Juventude-SE", "Ceará",
         "Copa Maria Bonita Feminino", "2026-12-19T23:00:00Z",
         "TV FPF, Canal GOL Brasil e Canal GOAT", "Brasil"),
        ("2026-12-20", "Liverpool Women", "Crystal Palace Women",
         "Women's Super League", "2026-12-20T14:00:00Z",
         "YouTube", "Inglaterra"),
        ("2026-12-20", "Al-Jazira", "Al-Gharafa",
         "Supercopa Emirados Árabes-Catar", "2026-12-20T16:00:00Z",
         "UOL Play", ""),
        ("2026-12-20", "Boca Juniors", "Amigos de Tevez",
         "Despedida de Carlos Tevez", "2026-12-20T22:00:00Z",
         "ESPN e Disney+", "Argentina"),
        ("2026-12-21", "Sport Recife", "Sampaio Corrêa",
         "Copa Maria Bonita Feminino", "2026-12-21T18:45:00Z",
         "Globo (Nordeste), Globoplay, TV FPF, Canal GOAT e Canal GOL Brasil", "Brasil"),
        ("2026-12-21", "Piripiri", "ABC/União",
         "Copa Maria Bonita Feminino", "2026-12-21T23:30:00Z",
         "TV FPF, Canal GOAT e Canal GOL Brasil", "Brasil"),
        ("2026-12-22", "Confiança", "CRB Sub-20",
         "Amistoso de pré-temporada", "2026-12-22T18:00:00Z",
         "", "Brasil"),
        ("2026-12-22", "União São João", "Lemense",
         "Amistoso de pré-temporada", "2026-12-22T22:00:00Z",
         "", "Brasil"),
        ("2026-12-22", "Uberlândia", "URT",
         "Amistoso de pré-temporada", "2026-12-22T23:00:00Z",
         "", "Brasil"),
        # 2026-12-23: final da Copa Maria Bonita Feminino (Sport x
        # Piripiri, 15h30, Ilha do Retiro; Globo Nordeste, Globoplay,
        # sportv, TV FPF, Canal GOAT e Canal GOL Brasil) e amistosos
        # de pré-temporada paraibanos sem transmissão anunciada
        # (Treze x Decisão-PE 15h30, Serra Branca x Maguary-PE 17h e
        # Potiguar de Mossoró x Sousa 18h), que as fontes
        # internacionais não listaram.
        ("2026-12-23", "Sport Recife", "Piripiri",
         "Copa Maria Bonita Feminino", "2026-12-23T18:30:00Z",
         "Globo (Nordeste), Globoplay, sportv, TV FPF, Canal GOAT e Canal GOL Brasil", "Brasil"),
        ("2026-12-23", "Treze", "Decisão-PE",
         "Amistoso de pré-temporada", "2026-12-23T18:30:00Z",
         "", "Brasil"),
        ("2026-12-23", "Serra Branca", "Maguary-PE",
         "Amistoso de pré-temporada", "2026-12-23T20:00:00Z",
         "", "Brasil"),
        ("2026-12-23", "Potiguar de Mossoró", "Sousa",
         "Amistoso de pré-temporada", "2026-12-23T21:00:00Z",
         "", "Brasil"),
        # 2026-12-26: Boxing Day sem jogo brasileiro; Falkirk x
        # Dundee United (Escocês, 12h) e Melbourne City x Sydney
        # FC (Australiano Feminino, 01h15 no Canal GOL Brasil)
        # não vieram das fontes internacionais.
        ("2026-12-26", "Falkirk", "Dundee United",
         "SPFL Premiership", "2026-12-26T15:00:00Z",
         "", "Escócia"),
        ("2026-12-26", "Melbourne City Women", "Sydney FC Women",
         "A-League Women", "2026-12-26T04:15:00Z",
         "Canal GOL Brasil", "Austrália"),
        # 2026-12-27: no Brasil, Jogo dos Artistas 16h e Jogo das
        # Estrelas de Zico 18h no Pacaembu (sportv e ge TV) e a
        # final da Supercopa Maranhense IAPE x Olímpia/Araioses
        # às 16h no Nhozinho Santos, sem transmissão em vídeo
        # confirmada; feminino marroquino 12h na DAZN.
        ("2026-12-27", "Jogo dos Artistas", "Amigos de Zico",
         "Amistoso festivo", "2026-12-27T19:00:00Z",
         "sportv e ge TV", "Brasil"),
        ("2026-12-27", "Amigos de Zico", "Estrelas do Futebol",
         "Jogo das Estrelas", "2026-12-27T21:00:00Z",
         "sportv e ge TV", "Brasil"),
        ("2026-12-27", "IAPE", "Olímpia/Araioses",
         "Supercopa Maranhense", "2026-12-27T19:00:00Z",
         "", "Brasil"),
        ("2026-12-27", "Sporting Casablanca Women", "US Sidi Slimane Women",
         "Campeonato Marroquino Feminino", "2026-12-27T15:00:00Z",
         "DAZN", "Marrocos"),
        ("2026-12-27", "Hilal Témara Women", "Raja Ait Iazza Women",
         "Campeonato Marroquino Feminino", "2026-12-27T15:00:00Z",
         "DAZN", "Marrocos"),
        # 2026-12-28: sem jogo brasileiro oficial. Feminino
        # marroquino 11h, Mali 13h e Gâmbia 13h30, todos na DAZN,
        # que as fontes internacionais não listaram. Pyramids x
        # Zamalek foi antecipado para 27/12 e ZED x Smouha passou
        # para 29/12, não entram hoje.
        ("2026-12-28", "Union Touarga", "AS FAR Rabat",
         "Campeonato Marroquino Feminino", "2026-12-28T14:00:00Z",
         "DAZN", "Marrocos"),
        ("2026-12-28", "Djoliba", "Bakaridjan",
         "Campeonato do Mali", "2026-12-28T16:00:00Z",
         "DAZN", "Mali"),
        ("2026-12-28", "Stade Malien", "AS Kayes",
         "Campeonato do Mali", "2026-12-28T16:00:00Z",
         "DAZN", "Mali"),
        ("2026-12-28", "Bombada", "Hawks",
         "Campeonato da Gâmbia", "2026-12-28T16:30:00Z",
         "DAZN", "Gâmbia"),
        ("2026-12-28", "Colley Stars", "BST Galaxy",
         "Campeonato da Gâmbia", "2026-12-28T16:30:00Z",
         "DAZN", "Gâmbia"),
        ("2026-12-28", "Hart Academy", "Dutch Lions",
         "Campeonato da Gâmbia", "2026-12-28T16:30:00Z",
         "DAZN", "Gâmbia"),
        # 2026-12-29: no Brasil só o amistoso Londrina x
        # Operário-MS, às 10h no VGD (já vem da fonte, sem
        # transmissão confirmada). Faltaram Gâmbia 13h30,
        # Trinidad e Tobago à noite (DAZN) e a 2ª divisão
        # saudita de manhã, sem canal confirmado no Brasil.
        ("2026-12-29", "Greater Tomorrow", "Fortune",
         "Campeonato da Gâmbia", "2026-12-29T16:30:00Z",
         "DAZN", "Gâmbia"),
        ("2026-12-29", "Team Rhino", "Medina United",
         "Campeonato da Gâmbia", "2026-12-29T16:30:00Z",
         "DAZN", "Gâmbia"),
        ("2026-12-29", "Falcons", "Real de Banjul",
         "Campeonato da Gâmbia", "2026-12-29T16:30:00Z",
         "", "Gâmbia"),
        ("2026-12-29", "Caledonia AIA", "San Juan Jabloteh",
         "Campeonato de Trinidad e Tobago", "2026-12-29T22:00:00Z",
         "DAZN", "Trinidad e Tobago"),
        ("2026-12-29", "Club Sando", "Queen's Park",
         "Campeonato de Trinidad e Tobago", "2026-12-29T22:00:00Z",
         "DAZN", "Trinidad e Tobago"),
        ("2026-12-29", "Point Fortin", "Eagles FC",
         "Campeonato de Trinidad e Tobago", "2026-12-30T00:00:00Z",
         "DAZN", "Trinidad e Tobago"),
        ("2026-12-29", "Al Bukayriyah", "Al Najma",
         "Campeonato Saudita 2ª divisão", "2026-12-29T12:25:00Z",
         "", "Arábia Saudita"),
        ("2026-12-29", "Al Okhdood", "Al Orobah",
         "Campeonato Saudita 2ª divisão", "2026-12-29T12:45:00Z",
         "", "Arábia Saudita"),
        ("2026-12-29", "Al Wehda", "Jeddah Club",
         "Campeonato Saudita 2ª divisão", "2026-12-29T15:25:00Z",
         "", "Arábia Saudita"),
        # 2026-12-30: amistosos brasileiros que as fontes
        # internacionais não listaram ou listaram em horário
        # errado/duplicado (agenda local conferida em 30/12):
        # paulistas de manhã, gaúcho Brasil x Guarany 17h,
        # nordestinos à tarde e os horários certos de ASA,
        # Caxias, Goiatuba, Ponte Preta, Uberlândia, ABC e
        # Treze (as versões duplicadas 09h/17h saem abaixo).
        ("2026-12-30", "Monte Azul", "Francana",
         "Amistoso de pré-temporada", "2026-12-30T12:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "Bandeirante", "Marília",
         "Amistoso de pré-temporada", "2026-12-30T13:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "Coruripe", "Maruinense",
         "Amistoso de pré-temporada", "2026-12-30T18:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "ABC", "Campinense",
         "Amistoso de pré-temporada", "2026-12-30T18:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "Treze", "Palmeira-RN",
         "Amistoso de pré-temporada", "2026-12-30T18:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "Penedense", "Confiança",
         "Amistoso de pré-temporada", "2026-12-30T18:30:00Z",
         "YouTube (Poderoso Dragão)", "Brasil"),
        ("2026-12-30", "Sergipe", "Falcon",
         "Amistoso de pré-temporada", "2026-12-30T18:30:00Z",
         "", "Brasil"),
        ("2026-12-30", "América-RN", "Serra Branca",
         "Amistoso de pré-temporada", "2026-12-30T19:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "Brasil de Pelotas", "Guarany de Bagé",
         "Amistoso de pré-temporada", "2026-12-30T20:00:00Z",
         "", "Brasil"),
        ("2026-12-30", "QFC", "Cruzeiro-PB",
         "Amistoso de pré-temporada", "2026-12-30T20:00:00Z",
         "", "Brasil"),
        # 2027-01-02: abertura da Copinha (agenda brasileira
        # conferida em 02/01; fontes internacionais não listam).
        # Horários de Brasília: 8h45, 15h, 19h e 21h15.
        ("2027-01-02", "América-SP", "Athletic Club-MG",
         "Copinha", "2027-01-02T11:45:00Z",
         "YouTube Paulistão", "Brasil"),
        ("2027-01-02", "Grêmio", "Araucária-PR",
         "Copinha", "2027-01-02T18:00:00Z",
         "YouTube Paulistão", "Brasil"),
        ("2027-01-02", "Atlético-MG", "Ponte Preta",
         "Copinha", "2027-01-02T22:00:00Z",
         "CazéTV", "Brasil"),
        ("2027-01-02", "Francana", "União-TO",
         "Copinha", "2027-01-03T00:15:00Z",
         "YouTube Paulistão", "Brasil"),
    ]
    for _jogo_f in _jogos_confirmados_br:
        _dia_f, _casa_f, _fora_f, _liga_f, _hora_f, _canal_f = _jogo_f[:6]
        _pais_f = _jogo_f[6] if len(_jogo_f) > 6 else "Brasil"
        if _dia_f == dia:
            add_evento({
                "casa": _casa_f, "fora": _fora_f, "liga": _liga_f,
                "pais": _pais_f, "hora": _hora_f, "data": dia,
                "escudo_casa": "", "escudo_fora": "",
                "onde_assistir": _canal_f, "status": "",
            })

    # Jogos que uma fonte lista na data errada (conferido na agenda
    # do dia): ABC x Retrô é amistoso de 19/12, Almere City x
    # Vitesse foi adiado para 19/12 pela KNVB e Querétaro x Puebla
    # aparecia também às 09h de Brasília, quando o amistoso é um só.
    _jogos_excluir_dia = {
        ("2026-12-22", "orlando pirates", "polokwane", ""),
        ("2026-12-22", "es tunis", "es zarzis", ""),
        ("2026-12-22", "", "malatya ys", ""),
        ("2026-12-22", "adana 01", "amedspor", ""),
        # 2026-12-23: Uberlândia x URT foi em 22/12 às 20h (não hoje);
        # Caxias x Monsoon foi cancelado (jogo-treino fechado contra
        # o Inter Sub-23); Olympiakos x AEK aparecia duplicado.
        ("2026-12-23", "uberlandia", "urt", ""),
        ("2026-12-23", "caxias", "monsoon", ""),
        ("2026-12-23", "olympiakos", "aek", ""),
        # 2026-12-24: Maccabi Yavne x Maccabi Herzliya aparecia
        # duplicado abreviado (M Yavne x M Herzliya, mesmo horário).
        ("2026-12-24", "m yavne", "m herzliya", ""),
        # 2026-12-25: Natal sem jogo brasileiro e sem canal
        # brasileiro confirmado para nenhum jogo do dia;
        # Ironi Modiin x Hapoel Ramat Gan aparecia duplicado
        # abreviado (Ironi Modi'in x H Ramat Gan, mesmo horário).
        ("2026-12-25", "ironi modi", "h ramat gan", ""),
        # 2026-12-26: duplicados abreviados (Folkestone x
        # Dover, King's Lynn x Spalding, US Ben Guerdane x
        # Espérance de Tunis e Union Touarga x Renaissance
        # Zemamra apareciam duas vezes no mesmo horário).
        ("2026-12-26", "folkenstone", "dover afc", ""),
        ("2026-12-26", "king's lynn town", "spalding utd", ""),
        ("2026-12-26", "usbg", "esperance", ""),
        ("2026-12-26", "uts", "rca zemamra", ""),
        # 2026-12-27: Arábia Saudita x Catar foi cancelado e
        # ESZ x ES Sahel é o mesmo ES Zarzis x Étoile du Sahel
        # abreviado, no mesmo horário.
        ("2026-12-27", "saudi arabia", "qatar", ""),
        ("2026-12-27", "esz", "es sahel", ""),
        # 2026-12-29: Melbourne Victory x Wellington Phoenix
        # feminino (02h15) foi adiado por calor extremo; o
        # masculino segue às 05h45. Tigres x Jaiba Brava foi
        # remarcado para 30/12 e aparecia duas vezes hoje.
        ("2026-12-29", "melbourne victory", "wellington phoenix",
         "2026-12-29T05:15:00Z"),
        ("2026-12-29", "tigres", "jaiba brava", ""),
        # 2026-12-30: os mesmos amistosos apareciam duas vezes
        # (09h de uma fonte e 17h de outra, horários genéricos).
        # Saem as duas versões de quem tem horário local certo
        # (entra pela lista de confirmados acima); dos demais,
        # sai só a duplicada: mexicanos ficam às 17h e
        # Goiás/Anápolis, sem horário local confirmado, às 09h.
        # ABC x Campinense e Treze x Palmeira estavam 19h/20h,
        # quando são 15h. Hapoel Ramat Gan duplicado abreviado.
        ("2026-12-30", "asa", "guarany",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "caxias", "passo fundo",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "goiatuba", "gama",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "ponte preta", "barbarense",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "uberlandia", "crac",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "club america", "santos laguna",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "america", "santos",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "tigres", "jaiba brava",
         "2026-12-30T12:00:00Z"),
        ("2026-12-30", "goias", "aparecidense",
         "2026-12-30T20:00:00Z"),
        ("2026-12-30", "anapolis", "ceilandia",
         "2026-12-30T20:00:00Z"),
        ("2026-12-30", "abc", "campinense",
         "2026-12-30T22:00:00Z"),
        ("2026-12-30", "treze", "palmeira",
         "2026-12-30T23:00:00Z"),
        ("2026-12-30", "h ramat gan", "hapoel ta", ""),
        ("2026-12-18", "abc", "retro", ""),
        ("2026-12-18", "almere", "vitesse", ""),
        ("2026-12-18", "queretaro", "puebla", "2026-12-18T12:00:00Z"),
    }
    eventos = [item for item in eventos if not any(
        _d == dia and _a in sem_acento(item["casa"])
        and _b in sem_acento(item["fora"])
        and (not _h or item.get("hora") == _h)
        for (_d, _a, _b, _h) in _jogos_excluir_dia)]

    _canal_exato_dia = {
        ("2026-12-14", "atalanta", "genoa"): "SportyNet e Disney+",
        ("2026-12-14", "juventus", "monza"): "CazéTV e Disney+",
        ("2026-12-14", "espanyol", "celta"): "CazéTV",
        ("2026-12-14", "benfica", "braga"): "ESPN 4 e Disney+",
        ("2026-12-14", "gaziantep", "besiktas"): "Disney+",
        ("2026-12-14", "hull", "tottenham"): "ESPN e Disney+",
        ("2026-12-15", "europa", "malaga"): "Disney+",
        ("2026-12-15", "zamora", "betis"): "ESPN 2 e Disney+",
        ("2026-12-15", "antequera", "villarreal"): "Disney+",
        ("2026-12-15", "cartagena", "sevilla"): "Disney+",
        ("2026-12-15", "zaragoza", "barcelona"): "ESPN e Disney+",
        ("2026-12-15", "bologna", "palermo"): "SportyNet e YouTube",
        ("2026-12-15", "manchester city", "bradford"): "ESPN 4 e Disney+",
        ("2026-12-15", "barrow", "forest green"): "DAZN",
        ("2026-12-15", "hazem", "qadsiah"): "Canal GOAT e OneFootball",
        ("2026-12-15", "hazm", "qadisiyah"): "Canal GOAT e OneFootball",
        ("2026-12-15", "al ahli", "ettifaq"): "sportv, Canal GOAT e OneFootball",
        ("2026-12-15", "barnsley", "milton keynes"): "",
        ("2026-12-15", "doncaster", "oxford"): "",
        ("2026-12-15", "peterborough", "notts"): "",
        # 2026-12-16 conferido na agenda do dia (horário de Brasília):
        # final Intercontinental 13h, Paulista Feminino 20h30,
        # Champions Feminina ESPN/Disney+ (não SBT/TNT/HBO Max),
        # copas nacionais europeias e Saudita jogo a jogo.
        ("2026-12-16", "paris saint-germain", "mamelodi"): "Globo, sportv, Globoplay, ge TV e CazéTV",
        ("2026-12-16", "palmeiras", "ferroviaria"): "sportv, Record News, HBO Max e CazéTV",
        ("2026-12-16", "bayern", "barcelona"): "ESPN 2 e Disney+",
        ("2026-12-16", "roma", "real madrid"): "ESPN 3 e Disney+",
        ("2026-12-16", "leuven", "chelsea"): "Disney+ e YouTube da ESPN Brasil",
        ("2026-12-16", "hb", "benfica"): "Disney+",
        ("2026-12-16", "internazionale", "arsenal"): "Disney+",
        ("2026-12-16", "manchester city", "austria"): "Disney+",
        ("2026-12-16", "lyon", "hacken"): "Disney+",
        ("2026-12-16", "lyon", "haecken"): "Disney+",
        ("2026-12-16", "paris saint-germain", "juventus"): "Disney+",
        ("2026-12-16", "servette", "paris"): "Disney+",
        ("2026-12-16", "castellon", "albacete"): "Disney+",
        ("2026-12-16", "girona", "alaves"): "Disney+",
        ("2026-12-16", "reus", "real sociedad"): "Disney+",
        ("2026-12-16", "arosa", "atletico"): "ESPN 4 e Disney+",
        ("2026-12-16", "mirandes", "deportivo"): "Disney+",
        ("2026-12-16", "sant andreu", "valencia"): "Disney+",
        ("2026-12-16", "rayo majadahonda", "osasuna"): "Disney+",
        ("2026-12-16", "crystal palace", "sunderland"): "Disney+",
        ("2026-12-16", "liverpool", "bournemouth"): "ESPN e Disney+",
        ("2026-12-16", "napoli", "fiorentina"): "SportyNet e YouTube",
        ("2026-12-16", "sporting", "atletico"): "UOL Play e YouTube",
        ("2026-12-16", "al shabab", "neom"): "Canal GOAT e OneFootball",
        ("2026-12-16", "al fayha", "al nassr"): "sportv, XSports e Canal GOAT",
        ("2026-12-16", "al fateh", "al kholood"): "",
        ("2026-12-16", "kashima", "machida"): "Canal Zico 10 e YouTube",
        ("2026-12-16", "atromitos", "aek"): "SportyNet e YouTube",
        # 2026-12-17 conferido na agenda do dia (horário de Brasília):
        # Copa Maria Bonita 15h/20h, Copa do Rei Disney+ (Real Madrid
        # ESPN+Disney+), Carabao ESPN 4, Taça de Portugal só UOL Play,
        # Saudita jogo a jogo e Conference só 3 jogos na CazéTV —
        # os demais sem transmissão confirmada no Brasil.
        ("2026-12-17", "piripiri", "vitoria"): "TV FPF, Canal GOL Brasil e Canal GOAT",
        ("2026-12-17", "ceara", "abc"): "TV FPF, Canal GOL Brasil e Canal GOAT",
        ("2026-12-17", "cadiz", "sporting"): "Disney+",
        ("2026-12-17", "andorra", "tenerife"): "Disney+",
        ("2026-12-17", "granada", "athletic"): "Disney+",
        ("2026-12-17", "real avila", "real madrid"): "ESPN e Disney+",
        ("2026-12-17", "fleetwood", "everton"): "ESPN 4 e Disney+",
        ("2026-12-17", "leiria", "porto"): "UOL Play",
        ("2026-12-17", "benfica", "tondela"): "UOL Play",
        ("2026-12-17", "al riyadh", "al ittihad"): "Canal GOAT e OneFootball",
        ("2026-12-17", "al hilal", "abha"): "Canal GOAT, XSports e BandSports",
        ("2026-12-17", "al shamal", "shabab"): "UOL Play e YouTube",
        ("2026-12-17", "ajax", "getafe"): "CazéTV",
        ("2026-12-17", "monaco", "lincoln"): "CazéTV",
        ("2026-12-17", "panathinaikos", "brighton"): "CazéTV",
        ("2026-12-17", "atalanta", "mjallby"): "",
        ("2026-12-17", "borac", "riga"): "",
        ("2026-12-17", "braga", "egnatia"): "",
        ("2026-12-17", "cska", "thun"): "",
        ("2026-12-17", "lugano", "sint-truidense"): "",
        ("2026-12-17", "midtjylland", "hajduk"): "",
        ("2026-12-17", "nordsjlland", "kups"): "",
        ("2026-12-17", "twente", "kairat"): "",
        ("2026-12-17", "inter d'escaldes", "agf"): "",
        ("2026-12-17", "jablonec", "iberia"): "",
        ("2026-12-17", "gent", "brann"): "",
        ("2026-12-17", "kauno", "freiburg"): "",
        ("2026-12-17", "pafos", "heart"): "",
        ("2026-12-17", "red star", "trabzonspor"): "",
        ("2026-12-17", "craiova", "kbenhavn"): "",
        # 2026-12-18 conferido na agenda do dia (horário de
        # Brasília): Copa Maria Bonita 15h, Supercopa
        # Catar-Emirados no UOL, Saudita jogo a jogo, Bundesliga
        # com CazéTV/GOAT/XSports e CAF sem canal no Brasil.
        ("2026-12-18", "sydney", "perth"): "YouTube",
        ("2026-12-18", "khaleej", "diriyah"): "",
        ("2026-12-18", "taawoun", "faisaly"): "BandSports",
        ("2026-12-18", "al ain", "al sadd"): "UOL Play, UOL Esporte e YouTube",
        ("2026-12-18", "pyramids", "hilal omdurman"): "",
        ("2026-12-18", "kasimpasa", "fenerbahce"): "ESPN 4 e Disney+",
        ("2026-12-18", "cottbus", "kiel"): "Jovem Pan Esportes e OneFootball",
        ("2026-12-18", "nurnberg", "osnabruck"): "Romário TV e OneFootball",
        ("2026-12-18", "mixto", "sport"): "TV FPF, Canal GOL Brasil e Canal GOAT",
        ("2026-12-18", "viktoria colonia", "mannheim"): "OneFootball",
        ("2026-12-18", "viktoria koln", "mannheim"): "OneFootball",
        ("2026-12-18", "caxias", "camboriu"): "",
        ("2026-12-18", "ypiranga", "concordia"): "",
        ("2026-12-18", "jong psv", "eindhoven"): "Link Alviverde e YouTube",
        ("2026-12-18", "esperance", "petro"): "",
        ("2026-12-18", "es tunis", "petroleos"): "",
        ("2026-12-18", "bayern", "werder"): "CazéTV, Canal GOAT, XSports, sportv e OneFootball",
        ("2026-12-18", "verona", "cremonese"): "SportyNet e YouTube",
        ("2026-12-18", "west bromwich", "sheffield"): "ESPN 4 e Disney+",
        ("2026-12-18", "torreense", "porto"): "",
        ("2026-12-18", "queretaro", "puebla"): "",
        # 2026-12-19 conferido na agenda do dia (horário de
        # Brasília): Copa Maria Bonita 15h/20h, LaLiga na CazéTV,
        # Bundesliga jogo a jogo, Supercopa Saudita na Band e
        # final do Troféu dos Campeões às 19h30 na ESPN 4.
        ("2026-12-19", "kashima", "tokyo verdy"): "Canal Zico 10 e YouTube",
        ("2026-12-19", "karlsruher", "dresden"): "OneFootball",
        ("2026-12-19", "st. pauli", "hertha"): "Romário TV e OneFootball",
        ("2026-12-19", "wolfsburg", "bielefeld"): "Jovem Pan Esportes e OneFootball",
        ("2026-12-19", "birmingham", "west ham"): "ESPN 4 e Disney+",
        ("2026-12-19", "aston villa", "london city"): "XSports e Canal GOAT",
        ("2026-12-19", "brighton", "chelsea"): "YouTube",
        ("2026-12-19", "sevilla", "racing"): "CazéTV",
        ("2026-12-19", "sassuolo", "parma"): "Disney+",
        ("2026-12-19", "augsburg", "paderborn"): "OneFootball",
        ("2026-12-19", "leverkusen", "frankfurt"): "sportv, SportyNet e OneFootball",
        ("2026-12-19", "mainz", "colonia"): "OneFootball",
        ("2026-12-19", "elversberg", "hamburg"): "Canal GOAT e OneFootball",
        ("2026-12-19", "leeds", "fulham"): "ESPN 4 e Disney+",
        ("2026-12-19", "manchester city", "hull"): "CazéTV e Disney+",
        ("2026-12-19", "valencia", "espanyol"): "CazéTV",
        ("2026-12-19", "qadisiyah", "ahli"): "Band, BandSports e Canal GOAT",
        ("2026-12-19", "galatasaray", "alanyaspor"): "ESPN 2 e Disney+",
        ("2026-12-19", "milan", "como"): "CazéTV e Disney+",
        ("2026-12-19", "osasuna", "villareal"): "SportyNet e YouTube",
        ("2026-12-19", "osasuna", "villarreal"): "SportyNet e YouTube",
        ("2026-12-19", "leipzig", "dortmund"): "XSports, SportyNet e Romário TV",
        ("2026-12-19", "asteras", "paok"): "SportyNet e YouTube",
        ("2026-12-19", "argual", "real madrid"): "ESPN 4 e Disney+",
        ("2026-12-19", "vitoria", "sampaio"): "TV FPF, Canal GOL Brasil e Canal GOAT",
        ("2026-12-19", "bochum", "magdeburg"): "OneFootball",
        ("2026-12-19", "charleroi", "genk"): "DAZN",
        ("2026-12-19", "barcelona", "real sociedad"): "CazéTV",
        ("2026-12-19", "milizac", "paris saint-germain"): "CazéTV e N Sports",
        ("2026-12-19", "milizac", "psg"): "CazéTV e N Sports",
        ("2026-12-19", "les ulis", "aumone"): "CazéTV e N Sports",
        ("2026-12-19", "thaon", "quevilly"): "CazéTV e N Sports",
        ("2026-12-19", "river plate", "belgrano"): "ESPN 4 e Disney+",
        ("2026-12-19", "juventude-se", "ceara"): "TV FPF, Canal GOL Brasil e Canal GOAT",
        # 2026-12-20 conferido na agenda do dia (horário de
        # Brasília): final do Paulistão Feminino 15h30 com Globo
        # (SP), LaLiga só na CazéTV, Serie A SportyNet/Disney+,
        # Bundesliga jogo a jogo, Supercopa Saudita na Band e
        # despedida do Tevez 19h na ESPN/Disney+. Coupe de France
        # sem canal brasileiro confirmado nas grades principais:
        # fica sem canal inventado.
        ("2026-12-20", "ferroviaria", "palmeiras"): "Globo (SP), sportv, Record News, HBO Max e CazéTV",
        ("2026-12-20", "valencia", "real sociedad"): "YouTube",
        ("2026-12-20", "fiorentina", "bolonha"): "SportyNet, YouTube e Disney+",
        ("2026-12-20", "fiorentina", "bologna"): "SportyNet, YouTube e Disney+",
        ("2026-12-20", "aberdeen", "celtic"): "Canal GOL Brasil",
        ("2026-12-20", "manchester city", "everton"): "Canal GOAT e XSports",
        ("2026-12-20", "charlton", "arsenal"): "YouTube",
        ("2026-12-20", "heidenheim", "braunschweig"): "OneFootball",
        ("2026-12-20", "hannover", "kaiserslautern"): "OneFootball",
        ("2026-12-20", "darmstadt", "furth"): "OneFootball",
        ("2026-12-20", "rayo", "malaga"): "CazéTV",
        ("2026-12-20", "feyenoord", "twente"): "Disney+",
        ("2026-12-20", "brighton", "ipswich"): "ESPN e Disney+",
        ("2026-12-20", "nottingham", "everton"): "ESPN 4 e Disney+",
        ("2026-12-20", "sunderland", "crystal palace"): "YouTube da ESPN Brasil e Disney+",
        ("2026-12-20", "liverpool", "crystal palace"): "YouTube",
        ("2026-12-20", "torino", "cagliari"): "Disney+",
        ("2026-12-20", "venezia", "monza"): "Disney+",
        ("2026-12-20", "west ham", "birmingham"): "YouTube",
        ("2026-12-20", "freiburg", "stuttgart"): "SportyNet, Jovem Pan Esportes e OneFootball",
        ("2026-12-20", "rangers", "heart"): "Canal GOL Brasil",
        ("2026-12-20", "manchester united", "tottenham"): "YouTube",
        ("2026-12-20", "hamburger", "bayern"): "DAZN",
        ("2026-12-20", "celta", "atletico"): "CazéTV",
        ("2026-12-20", "go ahead", "ajax"): "ESPN 3 e Disney+",
        ("2026-12-20", "al nassr", "al kholood"): "Band, BandSports, sportv e Canal GOAT",
        ("2026-12-20", "besiktas", "rizespor"): "ESPN 4 e Disney+",
        ("2026-12-20", "jazira", "gharafa"): "UOL Play",
        ("2026-12-20", "arsenal", "manchester united"): "ESPN e Disney+",
        ("2026-12-20", "union berlin", "hoffenheim"): "Canal GOAT e OneFootball",
        ("2026-12-20", "genoa", "udinese"): "YouTube da ESPN Brasil e Disney+",
        ("2026-12-20", "alaves", "elche"): "CazéTV",
        ("2026-12-20", "alaves", "atletico"): "",
        ("2026-12-20", "getafe", "levante"): "CazéTV",
        ("2026-12-20", "aris", "aek"): "SportyNet e YouTube",
        ("2026-12-20", "schalke", "borussia"): "CazéTV e OneFootball",
        ("2026-12-20", "psv", "zwolle"): "ESPN 3 e Disney+",
        ("2026-12-20", "logrono", "barcelona"): "ESPN e Disney+",
        ("2026-12-20", "atalanta", "napoli"): "SportyNet, YouTube e Disney+",
        ("2026-12-20", "deportivo", "real madrid"): "CazéTV",
        ("2026-12-20", "nacional", "moreirense"): "",
        ("2026-12-20", "estrela", "maritimo"): "",
        ("2026-12-20", "santa clara", "guimaraes"): "YouTube da ESPN Brasil e Disney+",
        ("2026-12-20", "boca", "tevez"): "ESPN e Disney+",
        # 2026-12-21 conferido na agenda do dia (horário de
        # Brasília): semifinais da Copa Maria Bonita, LaLiga
        # CazéTV/SportyNet (ESPN não tem mais LaLiga), Português
        # ESPN 4, Premier League ESPN, Turco ESPN 3 e Saudita
        # jogo a jogo. Mumbai City x Inter Kashi é 11h de
        # Brasília (19h30 na Índia), não 08h30 da grade.
        ("2026-12-21", "macarthur", "central coast"): "YouTube",
        ("2026-12-21", "mumbai", "inter kashi"): "YouTube",
        ("2026-12-21", "al riyadh", "al hilal"): "BandSports, Canal GOAT e OneFootball",
        ("2026-12-21", "wolfsburg", "union berlin"): "DAZN",
        ("2026-12-21", "trabzonspor", "kocaelispor"): "ESPN 3 e Disney+",
        ("2026-12-21", "al ittihad", "al shabab"): "Canal GOAT, XSports e sportv2",
        ("2026-12-21", "bristol", "nottingham"): "YouTube",
        ("2026-12-21", "sport", "sampaio"): "Globo (Nordeste), Globoplay, TV FPF, Canal GOAT e Canal GOL Brasil",
        ("2026-12-21", "rio ave", "benfica"): "ESPN 4 e Disney+",
        ("2026-12-21", "celta", "eldense"): "DAZN",
        ("2026-12-21", "athletic", "betis"): "CazéTV, SportyNet e YouTube",
        ("2026-12-21", "chelsea", "aston villa"): "ESPN e Disney+",
        ("2026-12-21", "famalicao", "porto"): "ESPN 4 e Disney+",
        ("2026-12-21", "piripiri", "abc"): "TV FPF, Canal GOAT e Canal GOL Brasil",
        # 2026-12-22 conferido na agenda do dia (horário de
        # Brasília): sem jogo oficial brasileiro (final da Copa
        # Maria Bonita e Supercopa Saudita são 23/12); final da
        # Supercopa Italiana no SportyNet, Português jogo a jogo,
        # Índia e final do Mexicano Feminino no YouTube.
        ("2026-12-22", "bengaluru", "punjab"): "YouTube da Indian Super League",
        ("2026-12-22", "goa", "mohun"): "YouTube da Indian Super League",
        ("2026-12-22", "braga", "academico"): "ESPN 4 e Disney+",
        ("2026-12-22", "internazionale", "lazio"): "SportyNet e YouTube da SportyNet",
        ("2026-12-22", "sporting", "estoril"): "ESPN e Disney+",
        ("2026-12-22", "mansfield", "leyton"): "",
        ("2026-12-22", "america", "monterrey"): "YouTube da Liga Femenil BBVA",
        # 2026-12-23 conferido na agenda do dia (horário de
        # Brasília): final da Supercopa Saudita 13h (Band,
        # BandSports, XSports, sportv2 e Canal GOAT), Grego 15h no
        # SportyNet e Albanês na DAZN. Liga Portugal 2, Copa da
        # Turquia e Egípcio sem canal brasileiro confirmado ficam
        # sem canal (sem herdar de outra competição).
        ("2026-12-23", "al nassr", "al-ahli"): "Band, BandSports, XSports, sportv2 e Canal GOAT",
        ("2026-12-23", "olympiacos", "aek"): "SportyNet e YouTube da SportyNet",
        ("2026-12-23", "laci", "skenderbeu"): "DAZN",
        ("2026-12-23", "partizani", "elbasani"): "DAZN",
        ("2026-12-23", "vllaznia", "vora"): "DAZN",
        ("2026-12-23", "sport", "piripiri"): "Globo (Nordeste), Globoplay, sportv, TV FPF, Canal GOAT e Canal GOL Brasil",
        # 2026-12-24 conferido na agenda do dia (horário de
        # Brasília): véspera de Natal sem jogo brasileiro; o
        # único futebol com transmissão brasileira confirmada
        # é o Campeonato Albanês na DAZN, às 14h30. Copa da
        # Turquia, Marroquino e Egípcio sem canal brasileiro
        # confirmado ficam sem canal (sem inventar).
        ("2026-12-24", "teuta", "egnatia"): "DAZN",
        ("2026-12-24", "dinamo", "tirana"): "DAZN",
        # 2026-12-26 (Boxing Day, agenda brasileira):
        ("2026-12-26", "aston villa", "leeds"): "ESPN e Disney+",
        ("2026-12-26", "everton", "sunderland"): "YouTube da ESPN Brasil e Disney+ Premium",
        ("2026-12-26", "fulham", "brighton"): "ESPN e Disney+",
        ("2026-12-26", "ipswich", "brentford"): "ESPN 4 e Disney+",
        ("2026-12-26", "tottenham", "bournemouth"): "Disney+ Premium",
        ("2026-12-26", "hull", "liverpool"): "ESPN e Disney+",
        ("2026-12-26", "newcastle", "manchester city"): "ESPN e Disney+",
        ("2026-12-26", "sheffield united", "middlesbrough"): "ESPN 4 e Disney+",
        ("2026-12-26", "blackburn", "birmingham"): "ESPN 2 e Disney+",
        ("2026-12-26", "peterborough", "wycombe"): "Disney+ Premium",
        ("2026-12-26", "club brugge", "charleroi"): "DAZN",
        ("2026-12-26", "celtic", "motherwell"): "YouTube do Canal GOL Brasil",
        ("2026-12-26", "kilmarnock", "rangers"): "YouTube do Canal GOL Brasil",
        ("2026-12-26", "western sydney", "newcastle jets"): "YouTube da A-Leagues",
        ("2026-12-26", "trefelin", "briton ferry"): "YouTube do Sgorio",
        ("2026-12-26", "bolton", "burnley"): "",
        ("2026-12-26", "cardiff", "millwall"): "",
        ("2026-12-26", "charlton", "southampton"): "",
        ("2026-12-26", "lincoln", "west bromwich"): "",
        ("2026-12-26", "portsmouth", "watford"): "",
        ("2026-12-26", "preston", "derby"): "",
        ("2026-12-26", "queens park", "bristol"): "",
        ("2026-12-26", "stoke", "wrexham"): "",
        ("2026-12-26", "west ham", "norwich"): "",
        ("2026-12-26", "wolverhampton", "swansea"): "",
        ("2026-12-26", "bradford", "stockport"): "",
        ("2026-12-26", "burton", "sheffield wednesday"): "",
        ("2026-12-26", "doncaster", "wigan"): "",
        ("2026-12-26", "huddersfield", "blackpool"): "",
        ("2026-12-26", "leicester", "wimbledon"): "",
        ("2026-12-26", "luton", "bromley"): "",
        ("2026-12-26", "mansfield", "barnsley"): "",
        ("2026-12-26", "milton keynes", "leyton"): "",
        ("2026-12-26", "notts", "cambridge"): "",
        ("2026-12-26", "oxford", "plymouth"): "",
        ("2026-12-26", "stevenage", "reading"): "",
        # 2026-12-27 (agenda brasileira): Premier League jogo a
        # jogo (Palace x Arsenal é CazéTV e Disney+, não ESPN),
        # Português no YouTube da ESPN Brasil, Belga só
        # Anderlecht e Gent na DAZN, Escocês no Canal GOL Brasil,
        # Champions Asiática ESPN 4, Série B italiana só
        # Modena x Palermo no SportyNet, Supercopa da Albânia
        # DAZN e Australiano (masculino e feminino) no Canal
        # GOL Brasil; os demais sem canal confirmado ficam sem.
        ("2026-12-27", "coventry", "chelsea"): "ESPN e Disney+",
        ("2026-12-27", "conventry", "chelsea"): "ESPN e Disney+",
        ("2026-12-27", "manchester united", "nottingham"): "ESPN e Disney+",
        ("2026-12-27", "crystal palace", "arsenal"): "CazéTV e Disney+",
        ("2026-12-27", "santa clara", "estrela"): "YouTube da ESPN Brasil e Disney+",
        ("2026-12-27", "heart", "hibernian"): "YouTube do Canal GOL Brasil",
        ("2026-12-27", "anderlecht", "sint-truidense"): "DAZN",
        ("2026-12-27", "gent", "antwerp"): "DAZN",
        ("2026-12-27", "genk", "lommel"): "",
        ("2026-12-27", "mechelen", "zulte"): "",
        ("2026-12-27", "al nassr", "al wasl"): "ESPN 4 e Disney+",
        ("2026-12-27", "modena", "palermo"): "SportyNet e YouTube da SportyNet",
        ("2026-12-27", "egnatia", "dinamo"): "DAZN",
        ("2026-12-27", "melbourne city", "sydney"): "YouTube do Canal GOL Brasil",
        ("2026-12-27", "melbourne city", "auckland"): "YouTube do Canal GOL Brasil",
        ("2026-12-27", "adelaide united fc", "central coast"): "YouTube do Canal GOL Brasil",
        ("2026-12-27", "iape", "olimpia"): "",
        ("2026-12-27", "sporting casablanca", "sidi slimane"): "DAZN",
        ("2026-12-27", "hilal temara", "raja ait"): "DAZN",
        # 2026-12-28 (agenda brasileira): Liga Portugal jogo a
        # jogo (Gil Vicente x Arouca é só Disney+, sem ESPN),
        # Australiano e Australiano Feminino no YouTube da
        # A-Leagues, National League inglesa (5ª e 6ª divisões)
        # na DAZN e Egípcio sem transmissão confirmada no Brasil.
        ("2026-12-28", "maritimo", "braga"): "ESPN e Disney+",
        ("2026-12-28", "gil vicente", "arouca"): "Disney+",
        ("2026-12-28", "porto", "nacional"): "ESPN e Disney+",
        ("2026-12-28", "western sydney", "canberra"): "YouTube da A-Leagues",
        ("2026-12-28", "sydney", "macarthur"): "YouTube da A-Leagues",
        ("2026-12-28", "altrincham", "barrow"): "DAZN",
        ("2026-12-28", "afc fylde", "gateshead"): "DAZN",
        ("2026-12-28", "carlisle", "hartlepool"): "DAZN",
        ("2026-12-28", "halifax", "scunthorpe"): "DAZN",
        ("2026-12-28", "hornchurch", "boreham"): "DAZN",
        ("2026-12-28", "sutton", "southend"): "DAZN",
        ("2026-12-28", "tamworth", "kidderminster"): "DAZN",
        ("2026-12-28", "woking", "yeovil"): "DAZN",
        ("2026-12-28", "worthing", "aldershot"): "DAZN",
        ("2026-12-28", "merthyr", "brackley"): "DAZN",
        ("2026-12-28", "southport", "chester"): "DAZN",
        ("2026-12-28", "dagenham", "maidstone"): "DAZN",
        ("2026-12-28", "weston", "truro"): "DAZN",
        ("2026-12-28", "union touarga", "as far"): "DAZN",
        ("2026-12-28", "djoliba", "bakaridjan"): "DAZN",
        ("2026-12-28", "stade malien", "as kayes"): "DAZN",
        ("2026-12-28", "bombada", "hawks"): "DAZN",
        ("2026-12-28", "colley", "bst galaxy"): "DAZN",
        ("2026-12-28", "hart academy", "dutch lions"): "DAZN",
        ("2026-12-28", "al ahly", "al ittihad"): "",
        ("2026-12-28", "mokawloon", "abo qair"): "",
        ("2026-12-28", "el gouna", "ghazl"): "",
        ("2026-12-28", "alqana", "petrojet"): "",
        # 2026-12-29 (agenda brasileira): Premier League jogo a
        # jogo (Hull x Leeds só Disney+), Benfica x Sporting
        # ESPN 3 e Disney+, Casa Pia x Famalicão sem confirmação,
        # Championship só Wrexham (ESPN e Disney+) e Southampton
        # (Disney+) confirmados, League One sem transmissão,
        # National League na DAZN, Australiano no YouTube da
        # A-Leagues, Gâmbia/Trinidad na DAZN e o amistoso
        # brasileiro sem transmissão confirmada.
        ("2026-12-29", "melbourne victory", "wellington phoenix"): "YouTube da A-Leagues",
        ("2026-12-29", "londrina", "operario"): "",
        ("2026-12-29", "wrexham", "blackburn"): "ESPN e Disney+",
        ("2026-12-29", "casa pia", "famalicao"): "",
        ("2026-12-29", "hull", "leeds"): "Disney+",
        ("2026-12-29", "tottenham", "brighton"): "ESPN 4 e Disney+",
        ("2026-12-29", "everton", "manchester city"): "ESPN e Disney+",
        ("2026-12-29", "southampton", "west ham"): "Disney+",
        ("2026-12-29", "benfica", "sporting"): "ESPN 3 e Disney+",
        ("2026-12-29", "bristol city", "stoke"): "",
        ("2026-12-29", "burnley", "lincoln"): "",
        ("2026-12-29", "derby", "sheffield united"): "",
        ("2026-12-29", "middlesbrough", "bolton"): "",
        ("2026-12-29", "millwall", "portsmouth"): "",
        ("2026-12-29", "norwich", "charlton"): "",
        ("2026-12-29", "swansea", "queens park"): "",
        ("2026-12-29", "watford", "wolverhampton"): "",
        ("2026-12-29", "west bromwich", "preston"): "",
        ("2026-12-29", "birmingham", "cardiff"): "",
        ("2026-12-29", "forest green", "solihull"): "DAZN",
        ("2026-12-29", "boston united", "harrogate"): "DAZN",
        ("2026-12-29", "wealdstone", "eastleigh"): "DAZN",
        ("2026-12-29", "wimbledon", "luton"): "",
        ("2026-12-29", "barnsley", "burton"): "",
        ("2026-12-29", "blackpool", "bradford"): "",
        ("2026-12-29", "bromley", "oxford"): "",
        ("2026-12-29", "cambridge", "doncaster"): "",
        ("2026-12-29", "leyton orient", "leicester"): "",
        ("2026-12-29", "plymouth", "milton keynes"): "",
        ("2026-12-29", "sheffield wednesday", "mansfield"): "",
        ("2026-12-29", "stockport", "huddersfield"): "",
        ("2026-12-29", "wigan", "notts county"): "",
        ("2026-12-29", "wycombe", "stevenage"): "",
        ("2026-12-29", "reading", "peterborough"): "",
        ("2026-12-29", "greater tomorrow", "fortune"): "DAZN",
        ("2026-12-29", "team rhino", "medina"): "DAZN",
        ("2026-12-29", "falcons", "real de banjul"): "",
        ("2026-12-29", "caledonia", "san juan"): "DAZN",
        ("2026-12-29", "club sando", "queen"): "DAZN",
        ("2026-12-29", "point fortin", "eagles"): "DAZN",
        ("2026-12-29", "penafiel", "amarante"): "",
        ("2026-12-29", "zed", "smouha"): "",
        ("2026-12-29", "modern sport", "al-masry"): "",
        ("2026-12-29", "talaea", "ceramica"): "",
        ("2026-12-29", "wadi degla", "asyut"): "",
        ("2026-12-29", "al bukayriyah", "al najma"): "",
        ("2026-12-29", "al okhdood", "al orobah"): "",
        ("2026-12-29", "al wehda", "jeddah"): "",
        # 2026-12-30 (agenda brasileira): Premier League jogo a
        # jogo (Coventry e Newcastle só Disney+, Crystal Palace
        # no YouTube da ESPN Brasil, Ipswich na CazéTV),
        # Português só Disney+, Escocês só Dundee United e
        # Rangers no Canal GOL Brasil (demais sem confirmação)
        # e Australiano masculino e feminino no YouTube da
        # A-Leagues.
        ("2026-12-30", "coventry", "brentford"): "Disney+",
        ("2026-12-30", "crystal palace", "bournemouth"):
            "YouTube da ESPN Brasil e Disney+",
        ("2026-12-30", "fulham", "arsenal"): "ESPN e Disney+",
        ("2026-12-30", "manchester united", "sunderland"):
            "ESPN 2 e Disney+",
        ("2026-12-30", "newcastle", "nottingham"): "Disney+",
        ("2026-12-30", "aston villa", "liverpool"):
            "ESPN 4 e Disney+",
        ("2026-12-30", "ipswich", "chelsea"): "CazéTV e Disney+",
        ("2026-12-30", "estoril", "alverca"): "Disney+",
        ("2026-12-30", "dundee united", "celtic"):
            "Canal GOL Brasil (YouTube)",
        ("2026-12-30", "rangers", "dundee"):
            "Canal GOL Brasil (YouTube)",
        ("2026-12-30", "aberdeen", "motherwell"): "",
        ("2026-12-30", "hibernian", "st mirren"): "",
        ("2026-12-30", "kilmarnock", "falkirk"): "",
        ("2026-12-30", "st johnstone", "heart"): "",
        ("2026-12-30", "brisbane", "perth"):
            "YouTube da A-Leagues",
        # 2026-12-31 (agenda brasileira): Australiano masculino
        # e feminino no YouTube da A-Leagues; Saudita jogo a
        # jogo (Al Ettifaq só Canal GOAT, Al Ittihad sportv e
        # Canal GOAT, Al Kholood sem canal confirmado no Brasil).
        ("2026-12-31", "central coast", "melbourne"):
            "YouTube da A-Leagues",
        ("2026-12-31", "ettifaq", "fayha"):
            "Canal GOAT (YouTube)",
        ("2026-12-31", "kholood", "haz"): "",
        ("2026-12-31", "ittihad", "taawoun"):
            "sportv e Canal GOAT (YouTube)",
        # 2027-01-01 (agenda brasileira): Australiano no YouTube
        # da A-Leagues; Millwall só Disney+; Saudita jogo a jogo
        # (Abha sem canal confirmado, Neom Canal GOAT e Xsports,
        # Al Nassr x Al Hilal Band, Canal GOAT, Xsports e
        # BandSports); Galês 14h15 no Sgorio (YouTube).
        ("2027-01-01", "auckland", "adelaide"):
            "YouTube da A-Leagues",
        ("2027-01-01", "western sydney", "macarthur"):
            "YouTube da A-Leagues",
        ("2027-01-01", "millwall", "wolverhampton"): "Disney+",
        ("2027-01-01", "millwall", "wolves"): "Disney+",
        ("2027-01-01", "abha", "fateh"): "",
        ("2027-01-01", "neom", "ahli"):
            "Canal GOAT (YouTube) e Xsports",
        ("2027-01-01", "nassr", "hilal"):
            "Band, Canal GOAT (YouTube), Xsports e BandSports",
        ("2027-01-01", "colwyn", "caernarfon"):
            "Sgorio (YouTube)",
        # 2027-01-02 (agenda brasileira): Premier League jogo a
        # jogo (Arsenal na CazéTV, Nottingham no YouTube da ESPN
        # Brasil, Sunderland só Disney+), Espanhol na CazéTV,
        # Italiano jogo a jogo (Fiorentina e Monza na SportyNet,
        # Cagliari e Roma só Disney+), Francês jogo a jogo
        # (Troyes na CNN Esportes), Português ESPN e Disney+,
        # Escocês no Canal GOL Brasil, Saudita no Canal GOAT e
        # estaduais brasileiros nos canais das federações.
        ("2027-01-02", "brighton", "manchester united"):
            "ESPN e Disney+",
        ("2027-01-02", "arsenal", "ipswich"):
            "CazéTV e Disney+",
        ("2027-01-02", "brentford", "crystal palace"):
            "ESPN 4 e Disney+",
        ("2027-01-02", "liverpool", "coventry"):
            "ESPN e Disney+",
        ("2027-01-02", "nottingham", "fulham"):
            "YouTube da ESPN Brasil e Disney+",
        ("2027-01-02", "sunderland", "hull"): "Disney+",
        ("2027-01-02", "bournemouth", "aston villa"):
            "ESPN e Disney+",
        ("2027-01-02", "rayo", "atletico de madrid"): "CazéTV",
        ("2027-01-02", "rayo", "atletico madrid"): "CazéTV",
        ("2027-01-02", "levante", "valencia"): "CazéTV",
        ("2027-01-02", "real sociedad", "osasuna"): "CazéTV",
        ("2027-01-02", "espanhol", "barcelona"): "CazéTV",
        ("2027-01-02", "espanyol", "barcelona"): "CazéTV",
        ("2027-01-02", "cagliari", "genoa"): "Disney+",
        ("2027-01-02", "cagliari", "genova"): "Disney+",
        ("2027-01-02", "fiorentina", "lazio"):
            "SportyNet e Disney+",
        ("2027-01-02", "torino", "venezia"):
            "ESPN 2 e Disney+",
        ("2027-01-02", "roma", "frosinone"): "Disney+",
        ("2027-01-02", "monza", "milan"):
            "SportyNet e Disney+",
        ("2027-01-02", "monza", "milao"):
            "SportyNet e Disney+",
        ("2027-01-02", "brest", "marselha"):
            "CazéTV e Xsports",
        ("2027-01-02", "brest", "marseille"):
            "CazéTV e Xsports",
        ("2027-01-02", "lorient", "auxerre"): "CazéTV",
        ("2027-01-02", "monaco", "nice"): "CazéTV e Xsports",
        ("2027-01-02", "toulouse", "angers"): "CazéTV",
        ("2027-01-02", "troyes", "rennes"): "CNN Esportes",
        ("2027-01-02", "sporting", "santa clara"):
            "ESPN e Disney+",
        ("2027-01-02", "dundee", "dundee united"):
            "Canal GOL Brasil (YouTube)",
        ("2027-01-02", "diriyah", "shabab"):
            "Canal GOAT (YouTube)",
        ("2027-01-02", "qadsiah", "khaleej"):
            "Canal GOAT (YouTube) e BandSports",
        ("2027-01-02", "sao joseense", "cascavel"):
            "YouTube da Federação Paranaense",
        ("2027-01-02", "parana", "paranavai"):
            "YouTube da Federação Paranaense",
        ("2027-01-02", "sport", "decisao"): "TV FPF-PE",
        ("2027-01-02", "anapolina", "agro"):
            "TV Brasil Central",
        ("2027-01-02", "icasa", "maranguape"):
            "YouTube da TVC",
        ("2027-01-02", "america-sp", "athletic"):
            "YouTube Paulistão",
        ("2027-01-02", "gremio", "araucaria"):
            "YouTube Paulistão",
        ("2027-01-02", "atletico-mg", "ponte preta"): "CazéTV",
        ("2027-01-02", "francana", "uniao"):
            "YouTube Paulistão",
    }
    _hora_exata_dia = {
        ("2026-12-15", "al ahli", "ettifaq"): "2026-12-15T17:30:00Z",
        # Querétaro x Puebla: amistoso único às 18h de Brasília.
        ("2026-12-18", "queretaro", "puebla"): "2026-12-18T21:00:00Z",
        ("2026-12-19", "river plate", "belgrano"): "2026-12-19T22:30:00Z",
        # 2026-12-30: horários locais certos dos amistosos que
        # as fontes listavam duplicados 09h/17h (fica um só).
        ("2026-12-30", "ponte preta", "barbarense"):
            "2026-12-30T13:00:00Z",
        ("2026-12-30", "uberlandia", "crac"):
            "2026-12-30T19:00:00Z",
        ("2026-12-30", "caxias", "passo fundo"):
            "2026-12-30T21:00:00Z",
        ("2026-12-30", "goiatuba", "gama"):
            "2026-12-30T21:00:00Z",
        ("2026-12-30", "asa", "guarany"):
            "2026-12-30T22:30:00Z",
    }
    for item in eventos:
        for (_d, _a, _b), _hora in _hora_exata_dia.items():
            if _d == dia and _a in sem_acento(item["casa"]) and _b in sem_acento(item["fora"]):
                item["hora"] = _hora
    for item in eventos:
        if item["casa"].startswith("Conventry"):
            item["casa"] = item["casa"].replace("Conventry", "Coventry", 1)
        if item["fora"].startswith("Conventry"):
            item["fora"] = item["fora"].replace("Conventry", "Coventry", 1)
        for (_d, _a, _b), _canal in _canal_exato_dia.items():
            if _d == dia and _a in sem_acento(item["casa"]) and _b in sem_acento(item["fora"]):
                item["onde_assistir"] = _canal
        # Adelaide x Central Coast feminino é no YouTube da
        # A-Leagues; o masculino, no Canal GOL Brasil.
        if dia == "2026-12-27" and "adelaide" in sem_acento(item["casa"]) \
                and "women" in (item.get("liga") or "").lower():
            item["onde_assistir"] = "YouTube da A-Leagues"

    # Cascata de escudo (Iza, 2026-12-10): todo time com logo, nunca
    # círculo vazio. O que as fontes do dia não trouxeram, busca no
    # TheSportsDB por time (validando país para não pegar homônimo de
    # outro país); se nem assim existir escudo real, monograma bonito
    # com as iniciais do time.
    _pais_en = {"botsuana": "botswana", "camaroes": "cameroon", "egito": "egypt",
                "servia": "serbia", "iraque": "iraq", "polonia": "poland",
                "inglaterra": "england", "espanha": "spain", "italia": "italy",
                "alemanha": "germany", "franca": "france", "arabia saudita": "saudi arabia",
                "brasil": "brazil", "portugal": "portugal", "holanda": "netherlands"}
    def busca_escudo_tsdb(nome, pais):
        try:
            data = fetch_json("https://www.thesportsdb.com/api/v1/json/123/searchteams.php?t="
                              + urllib.parse.quote(nome))
        except Exception:
            return ""
        alvo = _pais_en.get(sem_acento(pais).strip(), sem_acento(pais).strip())
        for t in data.get("teams") or []:
            if (t.get("strSport") or "Soccer") != "Soccer":
                continue
            badge = t.get("strBadge") or t.get("strTeamBadge") or ""
            if not badge or not mesmo_time(nome, t.get("strTeam") or ""):
                continue
            pais_time = sem_acento(t.get("strCountry") or "").strip()
            if alvo and pais_time and alvo != pais_time:
                continue
            if tokens_time(nome) != tokens_time(t.get("strTeam") or "") and not (alvo and alvo == pais_time):
                continue
            return badge
        return ""
    def monograma(nome):
        import hashlib
        palavras = [w for w in re.split(r"[^A-Za-zÀ-ÿ0-9]+", nome or "") if w]
        iniciais = "".join(w[0] for w in palavras[:2]).upper() or "FC"
        cores = [("#0b3d2e", "#22c55e"), ("#0a2540", "#38bdf8"), ("#3b0764", "#a78bfa"),
                 ("#450a0a", "#f87171"), ("#422006", "#facc15"), ("#082f2e", "#2dd4bf")]
        fundo, acento = cores[int(hashlib.md5(sem_acento(nome).encode()).hexdigest(), 16) % len(cores)]
        svg = ("<svg xmlns='http://www.w3.org/2000/svg' width='240' height='240' viewBox='0 0 240 240'>"
               f"<defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'>"
               f"<stop offset='0' stop-color='{fundo}'/><stop offset='1' stop-color='#020617'/></linearGradient></defs>"
               f"<path d='M120 12 L208 42 V118 C208 172 168 208 120 228 C72 208 32 172 32 118 V42 Z' "
               f"fill='url(#g)' stroke='{acento}' stroke-width='7'/>"
               f"<circle cx='120' cy='104' r='52' fill='none' stroke='{acento}' stroke-width='4' opacity='.65'/>"
               f"<text x='120' y='126' text-anchor='middle' font-family='Arial,sans-serif' "
               f"font-size='58' font-weight='800' fill='#ffffff'>{iniciais}</text>"
               f"<text x='120' y='196' text-anchor='middle' font-family='Arial,sans-serif' "
               f"font-size='21' font-weight='700' letter-spacing='4' fill='{acento}'>FC</text></svg>")
        return "data:image/svg+xml;charset=utf-8," + urllib.parse.quote(svg, safe="")
    # Escudos reais conferidos de times que as fontes não trazem
    # (Mixto-PB feminino, da Paraíba — não confundir com o Mixto-MT).
    _escudo_exato_time = {
        "mixto-pb": "https://cdn-img.staticzz.com/img/logos/equipas/236578_imgbank_1712575755.png",
        "mixto pb": "https://cdn-img.staticzz.com/img/logos/equipas/236578_imgbank_1712575755.png",
    }
    for item in eventos:
        for lado in ("casa", "fora"):
            if not item.get("escudo_" + lado):
                item["escudo_" + lado] = _escudo_exato_time.get(
                    sem_acento(item[lado]).strip(), "")
    faltando = {}
    # Destaques e jogos do Brasil primeiro na busca de escudo, para o
    # limite de buscas não deixar jogo brasileiro com monograma.
    for item in sorted(eventos, key=lambda i: (
            0 if (i.get("pais") or "").lower() in ("brasil", "brazil") else 1,
            0 if eh_destaque(i) else 1)):
        for lado in ("casa", "fora"):
            if not item.get("escudo_" + lado):
                faltando[(item[lado], item.get("pais") or "")] = ""
    if faltando:
        with ThreadPoolExecutor(max_workers=8) as pool:
            achados = list(pool.map(lambda k: busca_escudo_tsdb(k[0], k[1]),
                                    list(faltando)[:60]))
        for chave, badge in zip(list(faltando)[:60], achados):
            faltando[chave] = badge
    for item in eventos:
        for lado in ("casa", "fora"):
            if item.get("escudo_" + lado):
                item["escudo_" + lado + "_tipo"] = "real"
            else:
                badge = faltando.get((item[lado], item.get("pais") or "")) or ""
                if badge:
                    item["escudo_" + lado] = badge
                    item["escudo_" + lado + "_tipo"] = "real"
                else:
                    item["escudo_" + lado] = monograma(item[lado])
                    item["escudo_" + lado + "_tipo"] = "monograma"
    for item in eventos:
        item["genero"] = "feminino" if eh_feminino(item) else "masculino"
        item["destaque"] = eh_destaque(item)
    eventos.sort(key=lambda i: (0 if i["destaque"] else 1,
                                parse_hora(i.get("hora")) or datetime.datetime.max.replace(tzinfo=datetime.timezone.utc),
                                i.get("liga") or "", i.get("casa") or ""))
    resp = jsonify({"dia": dia, "jogos": eventos, "total": len(eventos),
                    "fonte": "guia-jogos (ESPN+Livescore+OneFootball+TheSportsDB)",
                    "femininos": sum(1 for i in eventos if i["genero"] == "feminino"),
                    "masculinos": sum(1 for i in eventos if i["genero"] == "masculino")})
    resp.headers["Cache-Control"] = "no-store"
    return resp

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
