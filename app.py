import os
import json
import pymysql
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify, render_template, session, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
import secrets
import click
from flask import g, abort, redirect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from database import get_connection

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ['SECRET_KEY'],
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
)
if len(app.secret_key) < 32:
    raise RuntimeError('Configure uma SECRET_KEY aleatória de pelo menos 32 caracteres.')

limiter = Limiter(get_remote_address, app=app, storage_uri='memory://')


def db():
    if 'conn' not in g:
        g.conn = get_connection()
    return g.conn


@app.teardown_appcontext
def fechar_conexao(exc):
    conn = g.pop('conn', None)
    if conn is not None and conn.open:
        conn.close()


@app.after_request
def proteger_resposta(response):
    response.headers.update({
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
    })
    return response


@app.errorhandler(429)
def excesso(exc):
    return jsonify(status='error', message='Muitas tentativas. Aguarde um minuto.'), 429


@app.before_request
def verificar_acesso():
    # Cabeçalho não simples exige preflight entre origens. Não habilitar CORS.
    if request.method == 'POST':
        if request.headers.get('X-Sigarra') != '1':
            abort(403)
        if request.endpoint not in ('logout', 'enviar_apelo_modificacao'):
            if not request.is_json or not isinstance(request.get_json(silent=True), dict):
                abort(400)
    if request.endpoint in (None, 'index', 'login', 'cadastrar', 'logout'):
        return
    permissoes = {
        'coordenador_page': ('coordenador',),
        'listar_todas_solicitacoes': ('coordenador',),
        'alterar_status_solicitacao': ('coordenador',),
        'buscar_grade_aluno': ('coordenador',),
        'listar_oferta_turmas': ('aluno',),
        'salvar_matricula_atual': ('aluno',),
        'minha_matricula_atual': ('aluno',),
        'enviar_apelo_modificacao': ('aluno',),
        'minhas_solicitacoes': ('aluno',),
        'usuario_atual': ('aluno', 'coordenador'),
        'serve_upload': ('aluno', 'coordenador'),
    }
    if 'user_id' not in session:
        if request.endpoint == 'coordenador_page':
            return redirect('/')
        return jsonify(status='error', message='Faça login novamente.'), 401
    cursor = db().cursor(pymysql.cursors.DictCursor)
    cursor.execute('SELECT id, nome, cpf, perfil FROM usuarios WHERE id = %s', (session['user_id'],))
    g.usuario = cursor.fetchone()
    if not g.usuario or g.usuario['perfil'] != session.get('perfil'):
        session.clear()
        abort(401)
    if g.usuario['perfil'] not in permissoes.get(request.endpoint, ()):
        abort(403)


def iniciar_sessao(uid, perfil):
    session.clear()
    session.permanent = True
    session.update(user_id=uid, perfil=perfil)


def ids_validos(ids):
    return (isinstance(ids, list) and len(ids) <= 100
            and all(type(i) is int and 0 < i < 2**63 for i in ids)
            and len(set(ids)) == len(ids))


FUSO_RECIFE = timezone(timedelta(hours=-3))

UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg'}

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def limpar_cpf(cpf_bruto):
    if not isinstance(cpf_bruto, str):
        return ''
    cpf = cpf_bruto.strip().replace('.', '').replace('-', '')
    return cpf if cpf.isascii() and cpf.isdecimal() else ''

def validar_cpf(cpf_bruto):
    cpf_limpo = limpar_cpf(cpf_bruto)
    if len(cpf_limpo) != 11:
        return False
    if cpf_limpo == cpf_limpo[0] * 11:
        return False
    
    nums = [int(c) for c in cpf_limpo]
    soma1 = sum(nums[i] * (10 - i) for i in range(9))
    resto1 = (soma1 * 10) % 11
    if resto1 == 10:
        resto1 = 0
        
    soma2 = sum(nums[i] * (11 - i) for i in range(10))
    resto2 = (soma2 * 10) % 11
    if resto2 == 10:
        resto2 = 0
        
    return resto1 == nums[9] and resto2 == nums[10]

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/coordenador')
def coordenador_page():
    return render_template('coord_panel.html')

@app.route('/uploads/<path:filename>')
def serve_upload(filename):
    if os.path.basename(filename) != filename:
        abort(404)
    cursor = db().cursor()
    sql = 'SELECT id FROM solicitacoes_modificacao WHERE caminho_anexo = %s'
    params = [os.path.join(UPLOAD_FOLDER, filename)]
    if g.usuario['perfil'] == 'aluno':
        sql += ' AND aluno_id = %s'
        params.append(session['user_id'])
    cursor.execute(sql, tuple(params))
    if not cursor.fetchone():
        abort(404)
    return send_from_directory(UPLOAD_FOLDER, filename, as_attachment=True)


@app.get('/me')
def usuario_atual():
    return jsonify(status='success', user=g.usuario)


@app.post('/cadastrar')
@limiter.limit('5 per minute')
def cadastrar():
    data = request.json
    nome = data.get('nome')
    cpf = limpar_cpf(data.get('cpf'))
    senha = data.get('senha')

    if not isinstance(senha, str) or not 15 <= len(senha) <= 128:
        return jsonify(status='error', message='Use uma senha de 15 a 128 caracteres.'), 400
    if not isinstance(nome, str) or not 1 <= len(nome.strip()) <= 100 or not validar_cpf(cpf):
        return jsonify({"status": "error", "message": "Preencha o Nome, um CPF válido e Senha."}), 400

    try:
        conn = db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute("SELECT id FROM usuarios WHERE cpf = %s", (cpf,))
        if cursor.fetchone():
            return jsonify({"status": "error", "message": "CPF já cadastrado no sistema."}), 400

        senha_hash = generate_password_hash(senha)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO usuarios (nome, cpf, senha_hash, perfil) VALUES (%s, %s, %s, 'aluno')",
            (nome, cpf, senha_hash)
        )
        conn.commit()
        new_id = cursor.lastrowid

        iniciar_sessao(new_id, 'aluno')
        return jsonify({
            "status": "success",
            "message": "Cadastro realizado com sucesso!",
            "user": {"id": new_id, "nome": nome, "cpf": cpf, "perfil": "aluno"}
        }), 201
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/login', methods=['POST'])
@limiter.limit('10 per minute')
def login():
    session.clear()
    data = request.json
    cpf = limpar_cpf(data.get('cpf'))
    senha = data.get('senha')
    perfil = 'coordenador' if data.get('is_professor') is True else 'aluno'
    erro = jsonify(status='error', message='CPF ou senha incorretos.'), 401
    if len(cpf) != 11 or not isinstance(senha, str) or not 1 <= len(senha) <= 128:
        return erro
    cursor = db().cursor(pymysql.cursors.DictCursor)
    cursor.execute('SELECT id, nome, cpf, perfil, senha_hash FROM usuarios WHERE cpf = %s AND perfil = %s',
                   (cpf, perfil))
    usuario = cursor.fetchone()
    if not usuario or usuario['perfil'] != perfil:
        return erro
    try:
        if not check_password_hash(usuario.pop('senha_hash') or '', senha):
            return erro
    except (ValueError, TypeError):
        return erro
    iniciar_sessao(usuario['id'], perfil)
    return jsonify(status='success', user=usuario)


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({"status": "success", "message": "Sessão encerrada com sucesso."}), 200

@app.route('/listar-oferta-turmas', methods=['GET'])
def listar_oferta_turmas():
    try:
        conn = db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        query = """
            SELECT 
                d.id AS disciplina_id,
                d.nome AS disciplina_nome,
                d.bloco,
                t.id AS turma_id,
                t.codigo_turma,
                t.turno,
                t.horario AS horario_descricao
            FROM disciplinas d
            LEFT JOIN turmas t ON d.id = t.disciplina_id
            ORDER BY d.nome ASC, t.codigo_turma ASC
        """
        cursor.execute(query)
        rows = cursor.fetchall()

        disciplinas_map = {}
        for row in rows:
            disc_id = row['disciplina_id']
            if disc_id not in disciplinas_map:
                bloco_str = str(row['bloco'] or '').lower()
                categoria = 'basico'
                if 'eletiv' in bloco_str:
                    categoria = 'eletiva'
                elif 'profissional' in bloco_str or 'especifica' in bloco_str or 'engenharia' in bloco_str or '2' in bloco_str or '3' in bloco_str or '4' in bloco_str:
                    categoria = 'profissional'

                disciplinas_map[disc_id] = {
                    "id": disc_id,
                    "nome": row['disciplina_nome'],
                    "bloco": row['bloco'],
                    "categoria": categoria,
                    "turmas": []
                }
            if row['turma_id']:
                disciplinas_map[disc_id]['turmas'].append({
                    "turma_id": row['turma_id'],
                    "codigo_turma": row['codigo_turma'],
                    "turno": row['turno'],
                    "horario": row['horario_descricao']
                })

        return jsonify({"status": "success", "disciplinas": list(disciplinas_map.values())})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/salvar-matricula-atual', methods=['POST'])
def salvar_matricula_atual():
    if 'user_id' not in session:
        return jsonify({"status": "error", "message": "Sessão expirada."}), 401

    aluno_id = session['user_id']
    data = request.json
    turmas_ids = data.get('turmas_ids')
    if not ids_validos(turmas_ids):
        abort(400)

    try:
        conn = db()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM matricula_atual WHERE aluno_id = %s", (aluno_id,))
        for t_id in turmas_ids:
            cursor.execute(
                "INSERT INTO matricula_atual (aluno_id, turma_id) VALUES (%s, %s)",
                (aluno_id, t_id)
            )
        conn.commit()
        return jsonify({"status": "success", "message": "Grade atual salva com sucesso!"})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/minha-matricula-atual', methods=['GET'])
def minha_matricula_atual():
    if 'user_id' not in session:
        return jsonify({"status": "error", "message": "Não autenticado"}), 401

    aluno_id = session['user_id']
    try:
        conn = db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        query = """
            SELECT m.turma_id, d.nome AS disciplina_nome, t.codigo_turma, t.turno, t.horario AS horario_descricao
            FROM matricula_atual m
            JOIN turmas t ON m.turma_id = t.id
            JOIN disciplinas d ON t.disciplina_id = d.id
            WHERE m.aluno_id = %s
        """
        cursor.execute(query, (aluno_id,))
        matriculas = cursor.fetchall()
        return jsonify({"status": "success", "matriculas": matriculas})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/enviar-apelo-modificacao', methods=['POST'])
def enviar_apelo_modificacao():
    if 'user_id' not in session:
        return jsonify({"status": "error", "message": "Sessão expirada."}), 401

    aluno_id = session['user_id']
    justificativa = request.form.get('justificativa', '')

    try:
        turmas_remover = json.loads(request.form.get('turmas_remover', '[]'))
        turmas_adicionar = json.loads(request.form.get('turmas_adicionar', '[]'))
    except ValueError:
        abort(400)
    if not ids_validos(turmas_remover) or not ids_validos(turmas_adicionar):
        abort(400)
    if set(turmas_remover).intersection(turmas_adicionar):
        abort(400)

    if not turmas_adicionar and not turmas_remover:
        return jsonify({"status": "error", "message": "Selecione ao menos uma disciplina para adicionar ou remover."}), 400

    caminho_arquivo = None
    file = request.files.get('documento')
    if file and file.filename != '':
        if not allowed_file(file.filename):
            return jsonify({"status": "error", "message": "Formato de arquivo inválido. Envie apenas PDF, PNG ou JPG."}), 400
        ext = file.filename.rsplit('.', 1)[1].lower()
        filename = secrets.token_hex(20) + '.' + ext
        caminho_arquivo = os.path.join(app.config['UPLOAD_FOLDER'], f"apelo_{aluno_id}_{filename}")
        file.save(caminho_arquivo)

    try:
        conn = db()
        cursor = conn.cursor()
        agora = datetime.now(FUSO_RECIFE).strftime('%Y-%m-%d %H:%M:%S')

        cursor.execute(
            "INSERT INTO solicitacoes_modificacao (aluno_id, justificativa, caminho_anexo, data_solicitacao) VALUES (%s, %s, %s, %s)",
            (aluno_id, justificativa, caminho_arquivo, agora)
        )
        solicitacao_id = cursor.lastrowid

        for t_id in turmas_remover:
            cursor.execute(
                "INSERT INTO itens_solicitacao_modificacao (solicitacao_id, tipo, turma_id) VALUES (%s, 'REMOVER', %s)",
                (solicitacao_id, t_id)
            )

        for t_id in turmas_adicionar:
            cursor.execute(
                "INSERT INTO itens_solicitacao_modificacao (solicitacao_id, tipo, turma_id) VALUES (%s, 'ADICIONAR', %s)",
                (solicitacao_id, t_id)
            )

        conn.commit()
        return jsonify({"status": "success", "message": "Solicitação enviada com sucesso!", "solicitacao_id": solicitacao_id})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/aluno/minhas-solicitacoes', methods=['GET'])
def minhas_solicitacoes():
    if 'user_id' not in session:
        return jsonify({"status": "error", "message": "Não autenticado"}), 401

    aluno_id = session['user_id']
    try:
        conn = db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute("""
            SELECT id, justificativa, caminho_anexo, status, data_solicitacao
            FROM solicitacoes_modificacao
            WHERE aluno_id = %s
            ORDER BY data_solicitacao DESC
        """, (aluno_id,))
        solicitacoes = cursor.fetchall()

        if not solicitacoes:
            return jsonify({"status": "success", "solicitacoes": []})

        solicitacoes.reverse()
        for idx, s in enumerate(solicitacoes, start=1):
            s['numero_pedido'] = idx
            if isinstance(s.get('data_solicitacao'), datetime):
                s['data_solicitacao'] = s['data_solicitacao'].strftime('%Y-%m-%dT%H:%M:%S')
        solicitacoes.reverse()

        solicitacao_ids = [s['id'] for s in solicitacoes]
        format_strings = ','.join(['%s'] * len(solicitacao_ids))

        cursor.execute(f"""
            SELECT i.solicitacao_id, i.tipo, d.nome AS disciplina_nome, t.codigo_turma, t.horario AS horario_descricao
            FROM itens_solicitacao_modificacao i
            JOIN turmas t ON i.turma_id = t.id
            JOIN disciplinas d ON t.disciplina_id = d.id
            WHERE i.solicitacao_id IN ({format_strings})
        """, tuple(solicitacao_ids))
        todos_itens = cursor.fetchall()

        itens_por_solicitacao = {}
        for item in todos_itens:
            s_id = item.pop('solicitacao_id')
            if s_id not in itens_por_solicitacao:
                itens_por_solicitacao[s_id] = []
            itens_por_solicitacao[s_id].append(item)

        for s in solicitacoes:
            s['itens'] = itens_por_solicitacao.get(s['id'], [])

        return jsonify({"status": "success", "solicitacoes": solicitacoes})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/coordenador/solicitacoes', methods=['GET'])
def listar_todas_solicitacoes():
    try:
        conn = db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute("""
            SELECT 
                s.id, s.aluno_id, u.nome AS aluno_nome, u.cpf AS aluno_cpf, 
                s.justificativa, s.caminho_anexo, s.status, s.data_solicitacao
            FROM solicitacoes_modificacao s
            JOIN usuarios u ON s.aluno_id = u.id
            ORDER BY s.data_solicitacao ASC
        """)
        solicitacoes = cursor.fetchall()

        if not solicitacoes:
            return jsonify({"status": "success", "solicitacoes": []})

        contador_por_aluno = {}
        for s in solicitacoes:
            aluno_id = s['aluno_id']
            contador_por_aluno[aluno_id] = contador_por_aluno.get(aluno_id, 0) + 1
            s['numero_pedido_aluno'] = contador_por_aluno[aluno_id]
            if isinstance(s.get('data_solicitacao'), datetime):
                s['data_solicitacao'] = s['data_solicitacao'].strftime('%Y-%m-%dT%H:%M:%S')

        solicitacoes.reverse()
        solicitacao_ids = [s['id'] for s in solicitacoes]
        format_strings = ','.join(['%s'] * len(solicitacao_ids))

        cursor.execute(f"""
            SELECT i.solicitacao_id, i.tipo, d.nome AS disciplina_nome, t.codigo_turma, t.horario AS horario_descricao
            FROM itens_solicitacao_modificacao i
            JOIN turmas t ON i.turma_id = t.id
            JOIN disciplinas d ON t.disciplina_id = d.id
            WHERE i.solicitacao_id IN ({format_strings})
        """, tuple(solicitacao_ids))
        todos_itens = cursor.fetchall()

        itens_por_solicitacao = {}
        for item in todos_itens:
            s_id = item.pop('solicitacao_id')
            if s_id not in itens_por_solicitacao:
                itens_por_solicitacao[s_id] = []
            itens_por_solicitacao[s_id].append(item)

        for s in solicitacoes:
            s['itens'] = itens_por_solicitacao.get(s['id'], [])

        return jsonify({"status": "success", "solicitacoes": solicitacoes})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/coordenador/alterar-status', methods=['POST'])
def alterar_status_solicitacao():
    data = request.json
    solicitacao_id = data.get('id')
    novo_status = data.get('status')

    if not ids_validos([solicitacao_id]) or novo_status not in ('Deferido', 'Indeferido'):
        return jsonify({"status": "error", "message": "Dados incompletos."}), 400

    try:
        conn = db()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE solicitacoes_modificacao SET status = %s WHERE id = %s",
            (novo_status, solicitacao_id)
        )
        conn.commit()
        return jsonify({"status": "success", "message": f"Solicitação {novo_status.lower()} com sucesso!"})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.route('/coordenador/grade-aluno/<int:aluno_id>', methods=['GET'])
def buscar_grade_aluno(aluno_id):
    try:
        conn = db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute("""
            SELECT 
                d.nome AS disciplina_nome,
                d.bloco,
                t.codigo_turma,
                t.turno,
                t.horario AS horario_descricao
            FROM matricula_atual m
            JOIN turmas t ON m.turma_id = t.id
            JOIN disciplinas d ON t.disciplina_id = d.id
            WHERE m.aluno_id = %s
            ORDER BY d.bloco ASC, d.nome ASC
        """, (aluno_id,))
        matriculas = cursor.fetchall()
        return jsonify({"status": "success", "matriculas": matriculas})
    except Exception:
        return jsonify({"status": "error", "message": "Falha interna. Tente novamente."}), 500

@app.cli.command('senha-coordenador')
@click.option('--cpf', prompt='CPF do coordenador', hide_input=True)
@click.password_option(prompt='Nova senha')
def senha_coordenador(cpf, password):
    """Atualiza somente uma conta de coordenação já existente."""
    cpf = limpar_cpf(cpf)
    if len(cpf) != 11 or not 15 <= len(password) <= 128:
        raise click.ClickException('Use CPF com 11 dígitos e senha de 15 a 128 caracteres.')
    cursor = db().cursor()
    cursor.execute("UPDATE usuarios SET senha_hash=%s WHERE cpf=%s AND perfil='coordenador'",
                   (generate_password_hash(password), cpf))
    if cursor.rowcount != 1:
        db().rollback()
        raise click.ClickException('Não foi encontrada uma única conta. Nada alterado.')
    db().commit()
    click.echo('Senha atualizada. Troque SECRET_KEY para invalidar sessões antigas.')


if __name__ == '__main__':
    app.run()
