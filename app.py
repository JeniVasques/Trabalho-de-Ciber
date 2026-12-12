"""VulnCase Protótipo em Flask e SQLite.
"""
import csv
import io
import os
import re
import secrets
import sqlite3
from datetime import datetime

from flask import (Flask, Response, abort, flash, g, redirect,
                   render_template, request, session, url_for)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("VULNCASE_SECRET") or secrets.token_hex(32)
app.config["DATABASE"] = os.environ.get("VULNCASE_DB", os.path.join(BASE_DIR, "vulncase.db"))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB por requisição

# ---------------------------------------------------------------------
# Domínio
# ------------------------------------------------------------
SEVERIDADES = ["Crítica", "Alta", "Média", "Baixa", "Informativa"]
SEV_CLASSE = {"Crítica": "critica", "Alta": "alta", "Média": "media",
              "Baixa": "baixa", "Informativa": "info"}
STATUS = ["Aberto", "Em correção", "Corrigido", "Risco aceito"]
STATUS_ABERTOS = ("Aberto", "Em correção")
STATUS_CLASSE = {"Aberto": "aberto", "Em correção": "correcao",
                 "Corrigido": "corrigido", "Risco aceito": "aceito"}
ORIGENS = ["Rede / infraestrutura", "Aplicação web", "Aplicação móvel", "Código-fonte"]
OWASP_TOP10 = [
    "A01:2021 – Quebra de Controle de Acesso",
    "A02:2021 – Falhas Criptográficas",
    "A03:2021 – Injeção",
    "A04:2021 – Design Inseguro",
    "A05:2021 – Configuração de Segurança Incorreta",
    "A06:2021 – Componentes Vulneráveis e Desatualizados",
    "A07:2021 – Falhas de Identificação e Autenticação",
    "A08:2021 – Falhas de Integridade de Software e Dados",
    "A09:2021 – Falhas de Log e Monitoramento",
    "A10:2021 – Server-Side Request Forgery (SSRF)",
]
SEV_ORDEM_SQL = ("CASE f.severidade WHEN 'Crítica' THEN 1 WHEN 'Alta' THEN 2 "
                 "WHEN 'Média' THEN 3 WHEN 'Baixa' THEN 4 ELSE 5 END")
CWE_RE = re.compile(r"^CWE-\d{1,5}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS projetos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    nome        TEXT NOT NULL,
    ativo       TEXT,
    descricao   TEXT,
    responsavel TEXT,
    criado_em   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS achados (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    projeto_id    INTEGER NOT NULL REFERENCES projetos(id) ON DELETE CASCADE,
    titulo        TEXT NOT NULL,
    descricao     TEXT,
    origem        TEXT NOT NULL,
    severidade    TEXT NOT NULL,
    cvss          REAL,
    status        TEXT NOT NULL,
    responsavel   TEXT,
    owasp         TEXT,
    cwe           TEXT,
    evidencia     TEXT,
    recomendacao  TEXT,
    criado_em     TEXT NOT NULL,
    atualizado_em TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_achados_projeto ON achados(projeto_id);
"""


def agora():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


# --------------------------------------
# Banco de dados 
# --------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA)
        db.commit()


def obter_projeto(pid):
    p = get_db().execute("SELECT * FROM projetos WHERE id = ?", (pid,)).fetchone()
    if p is None:
        abort(404)
    return p


def obter_achado(aid):
    a = get_db().execute(
        "SELECT f.*, p.nome AS projeto_nome FROM achados f "
        "JOIN projetos p ON p.id = f.projeto_id WHERE f.id = ?", (aid,)).fetchone()
    if a is None:
        abort(404)
    return a


# ------------------------------------------
# Segurança da ferramenta
# -----------------------------------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.before_request
def proteger_csrf():
    if request.method == "POST":
        esperado = session.get("_csrf")
        recebido = request.form.get("_csrf", "")
        if not esperado or not secrets.compare_digest(esperado, recebido):
            abort(400, description="Token CSRF inválido ou ausente.")


@app.after_request
def headers_seguranca(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp


@app.context_processor
def globais_template():
    return {
        "csrf_token": csrf_token,
        "SEVERIDADES": SEVERIDADES, "STATUS": STATUS, "ORIGENS": ORIGENS,
        "OWASP_TOP10": OWASP_TOP10,
    }


# Globais (também visíveis em macros importadas)
app.jinja_env.globals["sev_classe"] = lambda s: SEV_CLASSE.get(s, "info")
app.jinja_env.globals["status_classe"] = lambda s: STATUS_CLASSE.get(s, "")


# ----------------------------------------
# Validação de entrada
# --------------------------------------
def texto(form, campo, maximo=5000):
    return (form.get(campo) or "").strip()[:maximo]


def validar_projeto(form):
    dados = {
        "nome": texto(form, "nome", 120),
        "ativo": texto(form, "ativo", 300),
        "descricao": texto(form, "descricao", 2000),
        "responsavel": texto(form, "responsavel", 120),
    }
    erros = [] if dados["nome"] else ["Informe o nome do projeto."]
    return dados, erros


def validar_achado(form):
    erros = []
    dados = {
        "titulo": texto(form, "titulo", 200),
        "descricao": texto(form, "descricao"),
        "origem": texto(form, "origem", 50),
        "severidade": texto(form, "severidade", 20),
        "status": texto(form, "status", 20),
        "responsavel": texto(form, "responsavel", 120),
        "owasp": texto(form, "owasp", 100),
        "cwe": texto(form, "cwe", 20).upper(),
        "evidencia": texto(form, "evidencia"),
        "recomendacao": texto(form, "recomendacao"),
    }
    try:
        dados["projeto_id"] = int(form.get("projeto_id", ""))
        if not get_db().execute("SELECT 1 FROM projetos WHERE id = ?",
                                (dados["projeto_id"],)).fetchone():
            erros.append("Projeto inexistente.")
    except ValueError:
        dados["projeto_id"] = None
        erros.append("Selecione um projeto.")

    if not dados["titulo"]:
        erros.append("Informe o título do achado.")
    if dados["origem"] not in ORIGENS:
        erros.append("Origem inválida.")
    if dados["severidade"] not in SEVERIDADES:
        erros.append("Severidade inválida.")
    if dados["status"] not in STATUS:
        erros.append("Status inválido.")
    if dados["owasp"] and dados["owasp"] not in OWASP_TOP10:
        erros.append("Categoria OWASP inválida.")
    if dados["cwe"]:
        if dados["cwe"].isdigit():
            dados["cwe"] = "CWE-" + dados["cwe"]
        if not CWE_RE.match(dados["cwe"]):
            erros.append("CWE deve ter o formato CWE-79.")

    cvss_txt = texto(form, "cvss", 5).replace(",", ".")
    dados["cvss"] = None
    if cvss_txt:
        try:
            dados["cvss"] = round(float(cvss_txt), 1)
            if not 0 <= dados["cvss"] <= 10:
                raise ValueError
        except ValueError:
            erros.append("CVSS deve ser um número entre 0.0 e 10.0.")
    return dados, erros


# --------------------------------------------------
# Painel
# ----------------------------------------------------
@app.route("/")
def dashboard():
    db = get_db()
    marc = ",".join("?" * len(STATUS_ABERTOS))
    total = db.execute("SELECT COUNT(*) FROM achados").fetchone()[0]
    abertos = db.execute(f"SELECT COUNT(*) FROM achados WHERE status IN ({marc})",
                         STATUS_ABERTOS).fetchone()[0]
    graves = db.execute(
        f"SELECT COUNT(*) FROM achados WHERE status IN ({marc}) "
        "AND severidade IN ('Crítica','Alta')", STATUS_ABERTOS).fetchone()[0]
    corrigidos = db.execute("SELECT COUNT(*) FROM achados WHERE status = 'Corrigido'").fetchone()[0]
    kpis = {"total": total, "abertos": abertos, "graves": graves,
            "pct": round(100 * corrigidos / total) if total else 0}

    def contagem(coluna, rotulos, so_abertos):
        filtro = f"WHERE status IN ({marc})" if so_abertos else ""
        params = STATUS_ABERTOS if so_abertos else ()
        linhas = dict(db.execute(
            f"SELECT {coluna}, COUNT(*) FROM achados {filtro} GROUP BY {coluna}", params).fetchall())
        return {"labels": rotulos, "values": [linhas.get(r, 0) for r in rotulos]}

    graficos = {
        "sev": contagem("severidade", SEVERIDADES, True),
        "status": contagem("status", STATUS, False),
        "origem": contagem("origem", ORIGENS, True),
    }

    prioridades = db.execute(
        f"SELECT f.*, p.nome AS projeto_nome FROM achados f JOIN projetos p ON p.id = f.projeto_id "
        f"WHERE f.status IN ({marc}) ORDER BY {SEV_ORDEM_SQL}, f.cvss DESC, f.criado_em LIMIT 8",
        STATUS_ABERTOS).fetchall()

    projetos = db.execute(
        f"""SELECT p.id, p.nome, COUNT(f.id) AS total,
               SUM(CASE WHEN f.status IN ({marc}) THEN 1 ELSE 0 END) AS abertos,
               SUM(CASE WHEN f.status IN ({marc}) AND f.severidade IN ('Crítica','Alta')
                   THEN 1 ELSE 0 END) AS graves
            FROM projetos p LEFT JOIN achados f ON f.projeto_id = p.id
            GROUP BY p.id ORDER BY graves DESC, abertos DESC, p.nome""",
        STATUS_ABERTOS * 2).fetchall()

    return render_template("dashboard.html", kpis=kpis, graficos=graficos,
                           prioridades=prioridades, projetos=projetos)


# ------------------------------------------------
# Projetos
# -----------------------------------------------
@app.route("/projetos")
def listar_projetos():
    projetos = get_db().execute(
        """SELECT p.*, COUNT(f.id) AS total,
              SUM(CASE WHEN f.status IN ('Aberto','Em correção') THEN 1 ELSE 0 END) AS abertos
           FROM projetos p LEFT JOIN achados f ON f.projeto_id = p.id
           GROUP BY p.id ORDER BY p.nome""").fetchall()
    return render_template("projetos.html", projetos=projetos)


@app.route("/projetos/novo", methods=["GET", "POST"])
def novo_projeto():
    dados = {}
    if request.method == "POST":
        dados, erros = validar_projeto(request.form)
        if not erros:
            db = get_db()
            cur = db.execute(
                "INSERT INTO projetos (nome, ativo, descricao, responsavel, criado_em) "
                "VALUES (?, ?, ?, ?, ?)",
                (dados["nome"], dados["ativo"], dados["descricao"], dados["responsavel"], agora()))
            db.commit()
            flash("Projeto cadastrado.", "ok")
            return redirect(url_for("ver_projeto", pid=cur.lastrowid))
        for e in erros:
            flash(e, "erro")
    return render_template("projeto_form.html", p=dados, editando=False)


@app.route("/projetos/<int:pid>")
def ver_projeto(pid):
    p = obter_projeto(pid)
    achados = get_db().execute(
        f"SELECT f.* FROM achados f WHERE f.projeto_id = ? "
        f"ORDER BY CASE WHEN f.status IN ('Aberto','Em correção') THEN 0 ELSE 1 END, "
        f"{SEV_ORDEM_SQL}, f.cvss DESC, f.criado_em", (pid,)).fetchall()
    return render_template("projeto.html", p=p, achados=achados)


@app.route("/projetos/<int:pid>/editar", methods=["GET", "POST"])
def editar_projeto(pid):
    p = obter_projeto(pid)
    if request.method == "POST":
        dados, erros = validar_projeto(request.form)
        if not erros:
            db = get_db()
            db.execute("UPDATE projetos SET nome=?, ativo=?, descricao=?, responsavel=? WHERE id=?",
                       (dados["nome"], dados["ativo"], dados["descricao"], dados["responsavel"], pid))
            db.commit()
            flash("Projeto atualizado.", "ok")
            return redirect(url_for("ver_projeto", pid=pid))
        for e in erros:
            flash(e, "erro")
        p = dict(dados, id=pid)
    return render_template("projeto_form.html", p=p, editando=True)


@app.route("/projetos/<int:pid>/excluir", methods=["POST"])
def excluir_projeto(pid):
    obter_projeto(pid)
    db = get_db()
    db.execute("DELETE FROM projetos WHERE id = ?", (pid,))
    db.commit()
    flash("Projeto e seus achados foram excluídos.", "ok")
    return redirect(url_for("listar_projetos"))


@app.route("/projetos/<int:pid>/relatorio")
def relatorio(pid):
    p = obter_projeto(pid)
    db = get_db()
    achados = db.execute(
        f"SELECT f.* FROM achados f WHERE f.projeto_id = ? ORDER BY {SEV_ORDEM_SQL}, f.cvss DESC",
        (pid,)).fetchall()
    por_sev = {s: 0 for s in SEVERIDADES}
    por_status = {s: 0 for s in STATUS}
    for a in achados:
        por_sev[a["severidade"]] += 1
        por_status[a["status"]] += 1
    abertos = [a for a in achados if a["status"] in STATUS_ABERTOS]
    return render_template("relatorio.html", p=p, achados=achados, abertos=abertos,
                           por_sev=por_sev, por_status=por_status, gerado_em=agora())


# ---------------------------------------------
# Achados
# ----------------------------------------------
def filtros_achados(args):
    where, params = [], []
    for campo, opcoes in (("severidade", SEVERIDADES), ("status", STATUS), ("origem", ORIGENS)):
        valor = args.get(campo, "")
        if valor in opcoes:
            where.append(f"f.{campo} = ?")
            params.append(valor)
    if args.get("projeto", "").isdigit():
        where.append("f.projeto_id = ?")
        params.append(int(args["projeto"]))
    if args.get("situacao") == "abertos":
        where.append("f.status IN ('Aberto','Em correção')")
    q = (args.get("q") or "").strip()[:100]
    if q:
        where.append("(f.titulo LIKE ? OR f.descricao LIKE ? OR f.cwe LIKE ? OR f.responsavel LIKE ?)")
        params += [f"%{q}%"] * 4
    sql = ("SELECT f.*, p.nome AS projeto_nome FROM achados f JOIN projetos p ON p.id = f.projeto_id "
           + ("WHERE " + " AND ".join(where) if where else "")
           + f" ORDER BY {SEV_ORDEM_SQL}, f.cvss DESC, f.criado_em DESC")
    return sql, params


@app.route("/achados")
def listar_achados():
    sql, params = filtros_achados(request.args)
    db = get_db()
    achados = db.execute(sql, params).fetchall()
    projetos = db.execute("SELECT id, nome FROM projetos ORDER BY nome").fetchall()
    return render_template("achados.html", achados=achados, projetos=projetos, f=request.args)


@app.route("/achados/exportar.csv")
def exportar_csv():
    sql, params = filtros_achados(request.args)
    achados = get_db().execute(sql, params).fetchall()

    def seguro(valor):
        
        valor = "" if valor is None else str(valor)
        return "'" + valor if valor[:1] in ("=", "+", "-", "@", "\t", "\r") else valor

    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    cab = ["id", "projeto_nome", "titulo", "origem", "severidade", "cvss", "status",
           "responsavel", "owasp", "cwe", "descricao", "evidencia", "recomendacao",
           "criado_em", "atualizado_em"]
    w.writerow(cab)
    for a in achados:
        w.writerow([seguro(a[c]) for c in cab])
    return Response("﻿" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=achados.csv"})


@app.route("/achados/novo", methods=["GET", "POST"])
def novo_achado():
    db = get_db()
    projetos = db.execute("SELECT id, nome FROM projetos ORDER BY nome").fetchall()
    if not projetos:
        flash("Cadastre um projeto antes de registrar achados.", "erro")
        return redirect(url_for("novo_projeto"))
    a = {"projeto_id": request.args.get("projeto", type=int), "status": "Aberto"}
    if request.method == "POST":
        a, erros = validar_achado(request.form)
        if not erros:
            dup = db.execute(
                "SELECT id FROM achados WHERE projeto_id = ? AND lower(titulo) = lower(?) "
                "AND status IN ('Aberto','Em correção')", (a["projeto_id"], a["titulo"])).fetchone()
            if dup and not request.form.get("confirmar_duplicado"):
                flash(f"Já existe um achado aberto com esse título neste projeto (#{dup['id']}). "
                      "Marque a confirmação para registrar mesmo assim.", "aviso")
                return render_template("achado_form.html", a=a, projetos=projetos,
                                       editando=False, duplicado=dup["id"])
            ts = agora()
            cur = db.execute(
                """INSERT INTO achados (projeto_id, titulo, descricao, origem, severidade, cvss, status,
                   responsavel, owasp, cwe, evidencia, recomendacao, criado_em, atualizado_em)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (a["projeto_id"], a["titulo"], a["descricao"], a["origem"], a["severidade"],
                 a["cvss"], a["status"], a["responsavel"], a["owasp"], a["cwe"],
                 a["evidencia"], a["recomendacao"], ts, ts))
            db.commit()
            flash("Achado registrado.", "ok")
            return redirect(url_for("ver_achado", aid=cur.lastrowid))
        for e in erros:
            flash(e, "erro")
    return render_template("achado_form.html", a=a, projetos=projetos, editando=False)


@app.route("/achados/<int:aid>")
def ver_achado(aid):
    return render_template("achado.html", a=obter_achado(aid))


@app.route("/achados/<int:aid>/editar", methods=["GET", "POST"])
def editar_achado(aid):
    a = obter_achado(aid)
    db = get_db()
    projetos = db.execute("SELECT id, nome FROM projetos ORDER BY nome").fetchall()
    if request.method == "POST":
        dados, erros = validar_achado(request.form)
        if not erros:
            db.execute(
                """UPDATE achados SET projeto_id=?, titulo=?, descricao=?, origem=?, severidade=?,
                   cvss=?, status=?, responsavel=?, owasp=?, cwe=?, evidencia=?, recomendacao=?,
                   atualizado_em=? WHERE id=?""",
                (dados["projeto_id"], dados["titulo"], dados["descricao"], dados["origem"],
                 dados["severidade"], dados["cvss"], dados["status"], dados["responsavel"],
                 dados["owasp"], dados["cwe"], dados["evidencia"], dados["recomendacao"],
                 agora(), aid))
            db.commit()
            flash("Achado atualizado.", "ok")
            return redirect(url_for("ver_achado", aid=aid))
        for e in erros:
            flash(e, "erro")
        a = dict(dados, id=aid)
    return render_template("achado_form.html", a=a, projetos=projetos, editando=True)


@app.route("/achados/<int:aid>/status", methods=["POST"])
def mudar_status(aid):
    a = obter_achado(aid)
    novo = request.form.get("status", "")
    if novo not in STATUS:
        abort(400)
    db = get_db()
    db.execute("UPDATE achados SET status = ?, atualizado_em = ? WHERE id = ?", (novo, agora(), aid))
    db.commit()
    flash(f"Status alterado para “{novo}”.", "ok")
    # Destino fixo no servidor
    if request.form.get("voltar") == "projeto":
        return redirect(url_for("ver_projeto", pid=a["projeto_id"]))
    return redirect(url_for("ver_achado", aid=aid))


@app.route("/achados/<int:aid>/excluir", methods=["POST"])
def excluir_achado(aid):
    a = obter_achado(aid)
    db = get_db()
    db.execute("DELETE FROM achados WHERE id = ?", (aid,))
    db.commit()
    flash("Achado excluído.", "ok")
    return redirect(url_for("ver_projeto", pid=a["projeto_id"]))


@app.errorhandler(400)
@app.errorhandler(404)
def erro(e):
    # Mensagem genérica
    return render_template("erro.html", codigo=e.code,
                           mensagem=getattr(e, "description", "")), e.code


init_db()

if __name__ == "__main__":
    # debug desligado por padrão
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("VULNCASE_DEBUG") == "1")
