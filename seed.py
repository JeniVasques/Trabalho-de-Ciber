"""Popula o banco com dados de exemplo para a demonstração.

Uso:  python seed.py          (só insere se o banco estiver vazio)
      python seed.py --reset  (apaga tudo e recria)
"""
import sys

from app import agora, app, get_db, init_db

PROJETOS = [
    ("Portal do Aluno", "https://portal.exemplo.edu.br (10.0.10.15)",
     "Aplicação web de matrícula e notas. Escopo: análise de rede do servidor, testes manuais "
     "na aplicação e revisão do código do módulo de login.", "Equipe Web"),
    ("App Cantina (Android)", "br.edu.exemplo.cantina v1.3 + API https://api.cantina.exemplo.edu.br",
     "Aplicativo móvel de pedidos e a API REST que ele consome.", "Equipe Mobile"),
]

# (projeto_idx, titulo, origem, severidade, cvss, status, responsavel, owasp, cwe,
#  descricao, evidencia, recomendacao)
ACHADOS = [
    (0, "SQL Injection no parâmetro 'id' da consulta de notas", "Aplicação web", "Crítica", 9.8,
     "Em correção", "Ana", "A03:2021 – Injeção", "CWE-89",
     "O parâmetro id em /notas é concatenado diretamente na consulta SQL, permitindo ler "
     "dados de outros alunos e de tabelas internas.",
     "GET /notas?id=1' OR '1'='1 HTTP/1.1\n→ retorna notas de todos os alunos\n\n"
     "sqlmap -u \"https://portal.exemplo.edu.br/notas?id=1\" --dbs\n[INFO] the back-end DBMS is MySQL",
     "Usar consultas parametrizadas (prepared statements) em todo acesso ao banco. "
     "Aplicar o princípio do menor privilégio ao usuário do banco. Validar: repetir o payload "
     "e o sqlmap após a correção."),
    (0, "XSS refletido no campo de busca", "Aplicação web", "Alta", 7.1, "Aberto", "Bruno",
     "A03:2021 – Injeção", "CWE-79",
     "O termo pesquisado é devolvido na página sem escape de HTML.",
     "GET /busca?q=<script>alert(document.cookie)</script>\n→ script executado no navegador",
     "Fazer escape contextual na saída (autoescape do template), validar a entrada e "
     "adicionar Content-Security-Policy restritiva."),
    (0, "Cookie de sessão sem HttpOnly e Secure", "Aplicação web", "Média", 5.4, "Corrigido", "Bruno",
     "A05:2021 – Configuração de Segurança Incorreta", "CWE-1004",
     "O cookie SESSIONID pode ser lido via JavaScript e trafega em HTTP.",
     "Set-Cookie: SESSIONID=8f2a...; Path=/",
     "Definir os atributos HttpOnly, Secure e SameSite=Lax no cookie de sessão."),
    (0, "Ausência de headers de segurança (CSP, HSTS, X-Frame-Options)", "Aplicação web", "Baixa", 3.1,
     "Aberto", "Carla", "A05:2021 – Configuração de Segurança Incorreta", "CWE-693",
     "As respostas HTTP não trazem headers de proteção do navegador.",
     "curl -I https://portal.exemplo.edu.br\nHTTP/1.1 200 OK\nServer: Apache/2.4.29 (Ubuntu)\n(sem CSP, HSTS, X-Frame-Options)",
     "Configurar Content-Security-Policy, Strict-Transport-Security, X-Frame-Options: DENY, "
     "X-Content-Type-Options: nosniff e ocultar a versão do servidor."),
    (0, "Serviço SSH exposto à internet com login por senha", "Rede / infraestrutura", "Alta", 7.5,
     "Aberto", "Diego", "A07:2021 – Falhas de Identificação e Autenticação", "CWE-307",
     "A porta 22 está acessível publicamente e aceita autenticação por senha, sem limite de tentativas.",
     "nmap -sV 10.0.10.15\n22/tcp  open  ssh   OpenSSH 7.6p1 Ubuntu\n80/tcp  open  http  Apache 2.4.29\n"
     "443/tcp open  https Apache 2.4.29\n3306/tcp open mysql MySQL 5.7.33",
     "Restringir a porta 22 por firewall/VPN, desativar login por senha (somente chave) e "
     "instalar fail2ban."),
    (0, "Banco MySQL acessível pela rede externa", "Rede / infraestrutura", "Crítica", 9.1,
     "Aberto", "Diego", "A05:2021 – Configuração de Segurança Incorreta", "CWE-284",
     "A porta 3306 responde a conexões de fora da rede interna.",
     "nmap -p3306 10.0.10.15\n3306/tcp open mysql",
     "Vincular o MySQL a 127.0.0.1 ou à rede interna (bind-address) e bloquear 3306 no firewall."),
    (0, "Apache 2.4.29 desatualizado com CVEs conhecidas", "Rede / infraestrutura", "Média", 6.5,
     "Risco aceito", "Diego", "A06:2021 – Componentes Vulneráveis e Desatualizados", "CWE-1104",
     "Versão do servidor web identificada por banner possui vulnerabilidades públicas. "
     "Atualização agendada para a janela de manutenção de janeiro.",
     "Server: Apache/2.4.29 (Ubuntu)",
     "Atualizar o Apache para a versão suportada mais recente e manter rotina de patches."),
    (0, "Senha do banco hardcoded no código-fonte", "Código-fonte", "Alta", 7.8, "Em correção", "Ana",
     "A07:2021 – Falhas de Identificação e Autenticação", "CWE-798",
     "Credenciais do banco estão escritas no arquivo de configuração versionado no Git.",
     "config/database.php, linha 12:\n$db_pass = \"Portal@2024\";",
     "Mover segredos para variáveis de ambiente ou cofre de segredos, trocar a senha exposta "
     "e remover do histórico do Git."),
    (0, "Senhas de usuários armazenadas com MD5 sem salt", "Código-fonte", "Alta", 7.5, "Aberto", "Ana",
     "A02:2021 – Falhas Criptográficas", "CWE-916",
     "O cadastro grava md5(senha), vulnerável a rainbow tables e força bruta.",
     "auth/register.php:\n$hash = md5($_POST['senha']);",
     "Usar bcrypt/Argon2 (password_hash) e migrar os hashes no próximo login."),
    (0, "IDOR: aluno acessa boletim de outro aluno trocando o ID", "Aplicação web", "Alta", 8.1,
     "Aberto", "Carla", "A01:2021 – Quebra de Controle de Acesso", "CWE-639",
     "O endpoint não verifica se o boletim pertence ao usuário autenticado.",
     "GET /boletim/1042 (logado como aluno 1041) → 200 OK com dados do aluno 1042",
     "Verificar no servidor se o recurso pertence ao usuário da sessão antes de responder."),
    (1, "Token da API salvo em SharedPreferences sem criptografia", "Aplicação móvel", "Média", 5.5,
     "Aberto", "Eduardo", "A02:2021 – Falhas Criptográficas", "CWE-312",
     "O token JWT fica em texto puro no armazenamento do app.",
     "/data/data/br.edu.exemplo.cantina/shared_prefs/auth.xml\n<string name=\"token\">eyJhbGciOi...</string>",
     "Usar EncryptedSharedPreferences / Android Keystore."),
    (1, "Logs com dados pessoais (insecure logging)", "Aplicação móvel", "Baixa", 3.3, "Corrigido",
     "Eduardo", "A09:2021 – Falhas de Log e Monitoramento", "CWE-532",
     "CPF e e-mail do usuário aparecem no Logcat.",
     "adb logcat | grep Cantina\nD/Cantina: login ok cpf=123.456.789-00",
     "Remover logs sensíveis em produção e usar ProGuard/R8 para retirar chamadas de debug."),
    (1, "API sem rate limiting no endpoint de login", "Aplicação web", "Média", 5.3, "Aberto", "Felipe",
     "A07:2021 – Falhas de Identificação e Autenticação", "CWE-307",
     "É possível enviar milhares de tentativas de senha sem bloqueio.",
     "1000 requisições POST /api/login em 30s → todas respondidas com 401, nenhum bloqueio",
     "Implementar limite de tentativas por IP/usuário e bloqueio progressivo."),
]


def main():
    init_db()
    with app.app_context():
        db = get_db()
        if "--reset" in sys.argv:
            db.execute("DELETE FROM achados")
            db.execute("DELETE FROM projetos")
            db.execute("DELETE FROM sqlite_sequence")
        elif db.execute("SELECT COUNT(*) FROM projetos").fetchone()[0]:
            print("Banco já possui dados. Use --reset para recriar.")
            return
        ts = agora()
        ids = []
        for nome, ativo, desc, resp in PROJETOS:
            cur = db.execute("INSERT INTO projetos (nome, ativo, descricao, responsavel, criado_em) "
                             "VALUES (?,?,?,?,?)", (nome, ativo, desc, resp, ts))
            ids.append(cur.lastrowid)
        for (pi, *campos) in ACHADOS:
            db.execute(
                """INSERT INTO achados (projeto_id, titulo, origem, severidade, cvss, status,
                   responsavel, owasp, cwe, descricao, evidencia, recomendacao, criado_em, atualizado_em)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (ids[pi], *campos, ts, ts))
        db.commit()
        print(f"OK: {len(PROJETOS)} projetos e {len(ACHADOS)} achados de exemplo inseridos.")


if __name__ == "__main__":
    main()
