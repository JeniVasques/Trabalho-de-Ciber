Alunos: Jenifer Gomes Vasques
        João Vitor Teixeira Costa

# VulnCase — Gestão de achados, riscos e correções

Protótipo funcional da **Trilha 3 — VulnCase** do Projeto Integrador (Segurança Aplicada e Privacidade).
Permite registrar projetos/ativos, cadastrar achados de segurança, priorizar por severidade/CVSS,
acompanhar o status da correção e gerar um relatório consolidado.

## Como rodar

Requisito: Python 3.9+.

```bash
# 1. (opcional) ambiente virtual
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/Mac: source .venv/bin/activate

# 2. instalar dependência
pip install -r requirements.txt

# 3. carregar dados de exemplo (2 projetos, 13 achados)
python seed.py            # use  python seed.py --reset  para zerar e recarregar

# 4. iniciar
python app.py
```

Acesse **http://127.0.0.1:5000**.

## Funcionalidades

| Requisito mínimo da trilha | Onde está |
|---|---|
| Cadastro de projeto ou ativo | Projetos → + Novo projeto |
| Cadastro de achados | + Novo achado |
| Severidade | Crítica / Alta / Média / Baixa / Informativa + nota CVSS (sugere a severidade automaticamente) |
| Status | Aberto / Em correção / Corrigido / Risco aceito (alterável direto na tabela) |
| Responsável | Campo por achado e por projeto |
| Descrição da correção proposta | Campo "Recomendação de correção" |
| Visualização consolidada | Painel com indicadores, gráficos e lista de prioridades |

**Extras implementados** (funcionalidades adicionais sugeridas no enunciado):
- Associação com **OWASP Top 10 (2021)** e **CWE** (com link para o MITRE)
- **Dashboard** com gráficos por severidade, status e origem
- **Deduplicação básica**: avisa se já existe achado aberto com o mesmo título no projeto
- **Relatório** por projeto (resumo executivo + detalhamento), pronto para imprimir/salvar em PDF
- **Exportação CSV** respeitando os filtros
- Campo de **evidência** (payload, saída do nmap, trecho de código…)
- Filtros e busca por texto

## Relação com as disciplinas do módulo

| Disciplina | Como aparece na ferramenta |
|---|---|
| **Segurança de Redes** | Origem "Rede / infraestrutura"; achados de varredura (portas expostas, SSH, MySQL, serviço desatualizado) com evidência do nmap |
| **Segurança de Aplicações Web e Móveis** | Origens "Aplicação web" e "Aplicação móvel"; SQLi, XSS, IDOR, cookies, armazenamento inseguro, insecure logging |
| **Projeto e Desenvolvimento de Código Seguro** | Origem "Código-fonte"; segredos hardcoded, hash fraco; mapeamento OWASP/CWE; recomendação de remediação ligada a cada achado. **Além disso, a própria ferramenta foi desenvolvida com práticas de código seguro** (abaixo). |

## Segurança da própria ferramenta (secure by design)

| Controle | Implementação | Ameaça mitigada |
|---|---|---|
| Consultas parametrizadas | Todo SQL usa `?` (sqlite3) | SQL Injection (A03 / CWE-89) |
| Escape de saída | Autoescape do Jinja2; nenhum `|safe` | XSS (A03 / CWE-79) |
| Token CSRF | Token por sessão validado em todo POST com `secrets.compare_digest` | CSRF (CWE-352) |
| Content-Security-Policy | `script-src 'self'`, sem JS inline, `frame-ancestors 'none'` | XSS, clickjacking |
| Headers de segurança | X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | A05 – configuração incorreta |
| Validação de entrada | Allowlist para severidade/status/origem/OWASP, regex para CWE, faixa 0–10 no CVSS, limites de tamanho | Dados inválidos / A04 |
| Cookie de sessão | HttpOnly + SameSite=Lax | Roubo de sessão |
| Exclusão só por POST | Ações destrutivas nunca via GET | CSRF via link/imagem |
| Proteção contra CSV Injection | Células começando com `= + - @` são prefixadas com `'` | Formula injection no Excel |
| Erros genéricos | Páginas 400/404 sem stack trace; `debug` desligado por padrão | Exposição de informação (A05) |
| Sem redirect aberto | Destinos de redirect definidos no servidor | Open redirect (CWE-601) |
| Limite de requisição | `MAX_CONTENT_LENGTH` = 1 MB | Negação de serviço simples |
| Segredo fora do código | `SECRET_KEY` via variável `VULNCASE_SECRET` (aleatória se ausente) | Segredo hardcoded (CWE-798) |

### Limitações conhecidas (trabalhos futuros)
- Não há autenticação/controle de acesso por usuário: pensado para uso local por uma equipe.
  Próximo passo: login com senha em bcrypt e perfis (analista / desenvolvedor / gestor).
- Sem upload de arquivos de evidência (apenas texto), o que evita riscos de upload inseguro.
- Sem histórico de alterações (trilha de auditoria) por achado.
- Rodar atrás de HTTPS em produção (habilitar `SESSION_COOKIE_SECURE` e HSTS).

## Estrutura

```
vulncase/
├── app.py            # rotas, validação, banco, controles de segurança
├── seed.py           # dados de exemplo para a demonstração
├── requirements.txt
├── templates/        # páginas (Jinja2)
└── static/           # CSS, JS e Chart.js local (funciona sem internet)
```

## Roteiro sugerido para a demonstração (5 min)
1. Painel: indicadores, gráficos e lista de prioridades.
2. Abrir o projeto "Portal do Aluno" e mostrar os achados de rede, web e código.
3. Cadastrar um achado novo ao vivo e digitar o CVSS para mostrar a severidade sugerida.
4. Tentar cadastrar o mesmo título e mostrar o aviso de duplicidade.
5. Mudar um status para "Corrigido" e mostrar o painel atualizado.
6. Gerar o relatório e salvar em PDF.
7. Mostrar os controles de segurança: tentar `<script>alert(1)</script>` em um título (aparece como texto) e mostrar os headers no DevTools.
