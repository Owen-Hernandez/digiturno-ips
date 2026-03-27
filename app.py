from flask import Flask, render_template, request, redirect, url_for, jsonify, flash, session, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, emit
from datetime import datetime, timedelta
from functools import wraps
import os
from flask_bcrypt import Bcrypt
from dotenv import load_dotenv  # NUEVO: Importar para cargar variables de entorno

load_dotenv()  # NUEVO: Cargar variables del archivo .env

app = Flask(__name__)
basedir = os.path.abspath(os.path.dirname(__file__))

# ========== CONFIGURACIÓN DE BASES DE DATOS ==========
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database', 'turnos.db')
app.config['SQLALCHEMY_BINDS'] = {
    'turnos': 'sqlite:///' + os.path.join(basedir, 'database', 'turnos.db'),
    'facturacion': 'sqlite:///' + os.path.join(basedir, 'database', 'facturacion.db')
}
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'clave-temporal-para-desarrollo')  # MODIFICADO
app.config['SESSION_TYPE'] = 'filesystem'

db = SQLAlchemy(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')
bcrypt = Bcrypt(app)

# ========== MODELOS ==========

class Usuario(db.Model):
    __bind_key__ = 'turnos'  # Los usuarios se guardan en la BD de turnos
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    nombre = db.Column(db.String(100), nullable=False)
    rol = db.Column(db.String(20), nullable=False)  # admin, generador, facturacion, agendamiento
    activo = db.Column(db.Boolean, default=True)

class Turno(db.Model):
    __bind_key__ = 'turnos'  # Para base de datos de turnos
    id = db.Column(db.Integer, primary_key=True)
    numero = db.Column(db.String(10), nullable=False)
    cedula = db.Column(db.String(20), nullable=False)
    nombre = db.Column(db.String(100), nullable=False)
    area = db.Column(db.String(50), nullable=False)
    fecha_creacion = db.Column(db.DateTime, default=db.func.current_timestamp())
    estado = db.Column(db.String(20), default='Pendiente')
    observaciones = db.Column(db.Text)

class Factura(db.Model):
    __bind_key__ = 'facturacion'  # Para base de datos de facturación
    id = db.Column(db.Integer, primary_key=True)
    numero = db.Column(db.String(10), nullable=False)
    cedula = db.Column(db.String(20), nullable=False)
    nombre = db.Column(db.String(100), nullable=False)
    area = db.Column(db.String(50), nullable=False)
    fecha_creacion = db.Column(db.DateTime, default=db.func.current_timestamp())
    estado = db.Column(db.String(20), default='Pendiente')
    observaciones = db.Column(db.Text)

# ========== DECORADORES PARA CONTROL DE ACCESO ==========

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'usuario_id' not in session:
            flash('Debe iniciar sesión para acceder a esta página.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated_function(*args, **kwargs):
            usuario = Usuario.query.get(session['usuario_id'])
            if not usuario or usuario.rol not in roles:
                flash('No tiene permisos para acceder a esta página.', 'danger')
                return redirect(url_for('home'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# ========== FUNCIONES AUXILIARES ==========

def get_usuario_actual():
    if 'usuario_id' in session:
        return Usuario.query.get(session['usuario_id'])
    return None

def crear_usuarios_iniciales():
    """Crea los 7 usuarios iniciales del sistema"""
    usuarios = [
        # Admin
        {'username': 'admin', 'password': 'admin123', 'nombre': 'Administrador Sistema', 'rol': 'admin'},
        # Generador de turnos
        {'username': 'generador', 'password': 'generador123', 'nombre': 'Generador Turnos', 'rol': 'generador'},
        # Facturación (3 usuarios)
        {'username': 'fact1', 'password': 'fact123', 'nombre': 'Facturación 1', 'rol': 'facturacion'},
        {'username': 'fact2', 'password': 'fact123', 'nombre': 'Facturación 2', 'rol': 'facturacion'},
        {'username': 'fact3', 'password': 'fact123', 'nombre': 'Facturación 3', 'rol': 'facturacion'},
        # Agendamiento (2 usuarios)
        {'username': 'agenda1', 'password': 'agenda123', 'nombre': 'Agendamiento 1', 'rol': 'agendamiento'},
        {'username': 'agenda2', 'password': 'agenda123', 'nombre': 'Agendamiento 2', 'rol': 'agendamiento'},
    ]
    
    for user_data in usuarios:
        usuario_existente = Usuario.query.filter_by(username=user_data['username']).first()
        if not usuario_existente:
            # MODIFICADO: Ahora usamos bcrypt para generar hash seguro
            hashed_password = bcrypt.generate_password_hash(user_data['password']).decode('utf-8')
            nuevo_usuario = Usuario(
                username=user_data['username'],
                password_hash=hashed_password,  # ¡AHORA ES UN HASH SEGURO!
                nombre=user_data['nombre'],
                rol=user_data['rol'],
                activo=True
            )
            db.session.add(nuevo_usuario)
    
    db.session.commit()

# ========== RUTAS DE AUTENTICACIÓN ==========

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # MODIFICADO: Ahora verificamos con bcrypt
        usuario = Usuario.query.filter_by(username=username, activo=True).first()
        
        if usuario and bcrypt.check_password_hash(usuario.password_hash, password):
            session['usuario_id'] = usuario.id
            session['usuario_nombre'] = usuario.nombre
            session['usuario_rol'] = usuario.rol
            flash(f'Bienvenido, {usuario.nombre}!', 'success')
            
            # Redirigir según rol
            if usuario.rol == 'facturacion':
                return redirect(url_for('facturacion_home'))
            else:
                return redirect(url_for('home'))
        else:
            flash('Usuario o contraseña incorrectos', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Ha cerrado sesión exitosamente.', 'info')
    return redirect(url_for('login'))

# ========== RUTAS PRINCIPALES (TURNOS) ==========

@app.route('/')
@login_required
@role_required('admin', 'generador', 'agendamiento', 'facturacion')
def home():
    usuario = get_usuario_actual()
    return render_template('index.html', usuario=usuario)

@app.route('/generar_turno', methods=['POST'])
@login_required
@role_required('admin', 'generador')
def generar_turno():
    # Contadores por área (deberían guardarse en BD para persistencia)
    contadores_area = {
        'Medicina General': 1,
        'Odontología': 1,
        'Laboratorio': 1,
        'Farmacia': 1,
        'Radiografía': 1
    }
    
    # Consultar último número por área para persistencia
    for area in contadores_area:
        ultimo_turno = Turno.query.filter_by(area=area).order_by(Turno.id.desc()).first()
        if ultimo_turno:
            # Extraer número del último turno (ej: "MG-001" → 1)
            try:
                numero = int(ultimo_turno.numero.split('-')[1])
                contadores_area[area] = numero + 1
            except:
                pass
    
    area = request.form['area']
    cedula = request.form['cedula']
    nombre = request.form['nombre']
    
    if not cedula or not nombre:
        usuario = get_usuario_actual()
        return render_template('index.html', 
                             error=True,
                             mensaje_error="Debe ingresar cédula y nombre para generar el turno",
                             usuario=usuario)
    
    # Generar número de turno
    prefix = ''.join([palabra[0] for palabra in area.split()])[:2].upper()
    numero = f"{prefix}-{contadores_area[area]:03d}"
    
    # Guardar en base de datos
    nuevo_turno = Turno(
        numero=numero, 
        cedula=cedula, 
        nombre=nombre, 
        area=area, 
        estado='Pendiente'
    )
    db.session.add(nuevo_turno)
    db.session.commit()
    
    usuario = get_usuario_actual()
    return render_template('index.html', 
                         turno_generado=True,
                         area=area,
                         cedula=cedula,
                         nombre=nombre,
                         numero_turno=numero,
                         hora_actual=datetime.now().strftime('%H:%M'),
                         usuario=usuario)

@app.route('/gestion')
@app.route('/gestion/<int:page>')
@login_required
@role_required('admin', 'agendamiento')
def gestion(page=1):
    per_page = 10
    
    query = Turno.query.filter(
        Turno.estado.in_(['Atendido', 'No Atendido'])
    ).order_by(Turno.fecha_creacion.desc())
    
    turnos_activos = Turno.query.filter(
        Turno.estado.in_(['Pendiente', 'Llamado'])
    ).order_by(Turno.fecha_creacion.desc()).all()
    
    turnos_historial = query.paginate(page=page, per_page=per_page, error_out=False)
    
    usuario = get_usuario_actual()
    return render_template('gestion_turnos.html', 
                         turnos_activos=turnos_activos,
                         turnos_historial=turnos_historial,
                         current_page=page,
                         usuario=usuario)

# ========== SISTEMA DE TURNOS (CONTINUACIÓN) ==========

# Consultorios por área (compartido entre turnos y facturación)
consultorios_por_area = {
    'Medicina General': ['Consultorio 101', 'Consultorio 102', 'Consultorio 103'],
    'Odontología': ['Consultorio 201', 'Consultorio 202'],
    'Laboratorio': ['Sala de Muestras 1', 'Sala de Muestras 2'],
    'Farmacia': ['Ventanilla 1', 'Ventanilla 2', 'Ventanilla 3'],
    'Radiografía': ['Sala de Radiografía']
}

# Para asignar consultorios de forma rotativa
consultorio_index = {area: 0 for area in consultorios_por_area.keys()}

@app.route('/llamar_turno/<int:id>')
@login_required
@role_required('admin', 'agendamiento')
def llamar_turno(id):
    turno = Turno.query.get_or_404(id)
    turno.estado = 'Llamado'
    db.session.commit()
    
    # Obtener consultorio para este turno
    consultorios = consultorios_por_area.get(turno.area, ['Consultorio General'])
    idx = consultorio_index.get(turno.area, 0)
    consultorio = consultorios[idx]
    
    # Rotar el consultorio para el próximo turno de esta área
    consultorio_index[turno.area] = (idx + 1) % len(consultorios)
    
    # Emitir evento de WebSocket a todos los clientes conectados
    socketio.emit('nuevo_turno_llamado', {
        'numero': turno.numero,
        'area': turno.area,
        'consultorio': consultorio,
        'nombre': turno.nombre,
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'es_rellamada': False,
        'tipo': 'turno'  # NUEVO: Identificar como turno
    })
    
    return redirect(url_for('gestion'))

@app.route('/rellamar_turno/<int:id>')
@login_required
@role_required('admin', 'agendamiento')
def rellamar_turno(id):
    turno = Turno.query.get_or_404(id)
    
    if turno.estado != 'Llamado':
        return redirect(url_for('gestion'))
    
    # Obtener consultorio
    consultorios = consultorios_por_area.get(turno.area, ['Consultorio General'])
    consultorio_idx = turno.id % len(consultorios)
    consultorio = consultorios[consultorio_idx]
    
    # Emitir evento de rellamada
    socketio.emit('nuevo_turno_llamado', {
        'numero': turno.numero,
        'area': turno.area,
        'consultorio': consultorio,
        'nombre': turno.nombre,
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'es_rellamada': True,
        'tipo': 'turno'  # NUEVO: Identificar como turno
    })
    
    return redirect(url_for('gestion'))

# MODIFICADO: Ahora requiere POST con observación
@app.route('/atender_turno/<int:id>', methods=['POST'])
@login_required
@role_required('admin', 'agendamiento')
def atender_turno(id):
    turno = Turno.query.get_or_404(id)
    
    observacion = request.form.get('observacion', '').strip()
    if not observacion:
        flash('La observación es obligatoria al marcar como atendido', 'danger')
        return redirect(url_for('gestion'))
    
    if len(observacion) > 500:
        observacion = observacion[:500]
    
    turno.estado = 'Atendido'
    turno.observaciones = observacion
    db.session.commit()
    
    flash(f'Turno {turno.numero} marcado como atendido', 'success')
    return redirect(url_for('gestion'))

# MODIFICADO: Ahora requiere POST con observación
@app.route('/no_atender_turno/<int:id>', methods=['POST'])
@login_required
@role_required('admin', 'agendamiento')
def no_atender_turno(id):
    turno = Turno.query.get_or_404(id)
    
    observacion = request.form.get('observacion', '').strip()
    if not observacion:
        flash('La observación es obligatoria al marcar como no atendido', 'danger')
        return redirect(url_for('gestion'))
    
    if len(observacion) > 500:
        observacion = observacion[:500]
    
    turno.estado = 'No Atendido'
    turno.observaciones = observacion
    db.session.commit()
    
    flash(f'Turno {turno.numero} marcado como no atendido', 'warning')
    return redirect(url_for('gestion'))

@app.route('/verificar_observacion/<int:id>')
@login_required
@role_required('admin', 'agendamiento')
def verificar_observacion(id):
    turno = Turno.query.get_or_404(id)
    tiene_observacion = bool(turno.observaciones and turno.observaciones.strip())
    return jsonify({'tiene_observacion': tiene_observacion})

@app.route('/agregar_observacion', methods=['POST'])
@login_required
@role_required('admin', 'agendamiento')
def agregar_observacion():
    turno_id = request.form['turno_id']
    observacion = request.form['observacion'].strip()
    
    turno = Turno.query.get_or_404(turno_id)
    
    if turno.observaciones and turno.observaciones.strip():
        return redirect(url_for('gestion'))
    
    if not observacion:
        return redirect(url_for('gestion'))
    
    if len(observacion) > 500:
        observacion = observacion[:500]
    
    turno.observaciones = observacion
    db.session.commit()
    
    return redirect(url_for('gestion'))

# ========== PANTALLA TV ==========

@app.route('/pantalla_tv')
@login_required
def pantalla_tv():
    # Obtener los últimos 5 turnos llamados
    turnos_llamados = Turno.query.filter_by(estado='Llamado').order_by(
        Turno.fecha_creacion.desc()
    ).limit(5).all()
    
    # Obtener los últimos 5 facturas llamadas
    facturas_llamadas = Factura.query.filter_by(estado='Llamado').order_by(
        Factura.fecha_creacion.desc()
    ).limit(5).all()
    
    # Combinar y ordenar por fecha (más recientes primero)
    todos_llamados = []
    
    for turno in turnos_llamados:
        consultorios = consultorios_por_area.get(turno.area, ['Consultorio General'])
        consultorio_idx = turno.id % len(consultorios)
        consultorio = consultorios[consultorio_idx]
        
        todos_llamados.append({
            'id': turno.id,
            'numero': turno.numero,
            'area': turno.area,
            'consultorio': consultorio,
            'nombre': turno.nombre,
            'estado': turno.estado,
            'hora': turno.fecha_creacion.strftime('%H:%M'),
            'tipo': 'turno',
            'fecha': turno.fecha_creacion
        })
    
    for factura in facturas_llamadas:
        consultorios = consultorios_por_area.get(factura.area, ['Módulo General'])
        consultorio_idx = factura.id % len(consultorios)
        consultorio = consultorios[consultorio_idx]
        
        todos_llamados.append({
            'id': factura.id,
            'numero': factura.numero,
            'area': factura.area,
            'consultorio': consultorio,
            'nombre': factura.nombre,
            'estado': factura.estado,
            'hora': factura.fecha_creacion.strftime('%H:%M'),
            'tipo': 'factura',
            'fecha': factura.fecha_creacion
        })
    
    # Ordenar por fecha de creación (más recientes primero) y tomar solo 5
    todos_llamados.sort(key=lambda x: x['fecha'], reverse=True)
    turnos_con_consultorio = todos_llamados[:5]
    
    # Si todavía hay menos de 5, completar con turnos atendidos
    if len(turnos_con_consultorio) < 5:
        turnos_atendidos = Turno.query.filter_by(estado='Atendido').order_by(
            Turno.fecha_creacion.desc()
        ).limit(5 - len(turnos_con_consultorio)).all()
        
        for turno in turnos_atendidos:
            consultorios = consultorios_por_area.get(turno.area, ['Consultorio General'])
            consultorio_idx = turno.id % len(consultorios)
            consultorio = consultorios[consultorio_idx]
            
            turnos_con_consultorio.append({
                'id': turno.id,
                'numero': turno.numero,
                'area': turno.area,
                'consultorio': consultorio,
                'nombre': turno.nombre,
                'estado': turno.estado,
                'hora': turno.fecha_creacion.strftime('%H:%M'),
                'tipo': 'turno',
                'fecha': turno.fecha_creacion
            })
    
    usuario = get_usuario_actual()
    return render_template('pantalla_tv.html', 
                         turnos=turnos_con_consultorio,
                         total_turnos=len(turnos_con_consultorio),
                         usuario=usuario)

# ========== RUTAS DE FACTURACIÓN ==========

@app.route('/facturacion')
@login_required
@role_required('admin', 'facturacion')
def facturacion_home():
    usuario = get_usuario_actual()
    return render_template('facturacion/index.html', usuario=usuario)

@app.route('/facturacion/gestion')
@app.route('/facturacion/gestion/<int:page>')
@login_required
@role_required('admin', 'facturacion')
def facturacion_gestion(page=1):
    per_page = 10
    
    query = Factura.query.filter(
        Factura.estado.in_(['Atendido', 'No Atendido'])
    ).order_by(Factura.fecha_creacion.desc())
    
    facturas_activas = Factura.query.filter(
        Factura.estado.in_(['Pendiente', 'Llamado'])
    ).order_by(Factura.fecha_creacion.desc()).all()
    
    facturas_historial = query.paginate(page=page, per_page=per_page, error_out=False)
    
    usuario = get_usuario_actual()
    return render_template('facturacion/gestion.html', 
                         facturas_activas=facturas_activas,
                         facturas_historial=facturas_historial,
                         current_page=page,
                         usuario=usuario)

@app.route('/facturacion/generar', methods=['POST'])
@login_required
@role_required('admin', 'facturacion')
def facturacion_generar():
    # Contadores por área para facturación
    contadores_area = {
        'Medicina General': 1,
        'Odontología': 1,
        'Laboratorio': 1,
        'Farmacia': 1,
        'Radiografía': 1
    }
    
    # Consultar última factura por área
    for area in contadores_area:
        ultima_factura = Factura.query.filter_by(area=area).order_by(Factura.id.desc()).first()
        if ultima_factura:
            try:
                numero = int(ultima_factura.numero.split('-')[1])
                contadores_area[area] = numero + 1
            except:
                pass
    
    area = request.form['area']
    cedula = request.form['cedula']
    nombre = request.form['nombre']
    
    if not cedula or not nombre:
        usuario = get_usuario_actual()
        return render_template('facturacion/index.html', 
                             error=True,
                             mensaje_error="Debe ingresar cédula y nombre",
                             usuario=usuario)
    
    # Generar número de factura (mismo formato que turnos)
    prefix = ''.join([palabra[0] for palabra in area.split()])[:2].upper()
    numero = f"{prefix}-{contadores_area[area]:03d}"
    
    # Guardar en base de datos de facturación
    nueva_factura = Factura(
        numero=numero, 
        cedula=cedula, 
        nombre=nombre, 
        area=area, 
        estado='Pendiente'
    )
    db.session.add(nueva_factura)
    db.session.commit()
    
    usuario = get_usuario_actual()
    return render_template('facturacion/index.html', 
                         factura_generada=True,
                         area=area,
                         cedula=cedula,
                         nombre=nombre,
                         numero_factura=numero,
                         hora_actual=datetime.now().strftime('%H:%M'),
                         usuario=usuario)

@app.route('/facturacion/llamar/<int:id>')
@login_required
@role_required('admin', 'facturacion')
def facturacion_llamar(id):
    factura = Factura.query.get_or_404(id)
    factura.estado = 'Llamado'
    db.session.commit()
    
    # Obtener consultorio (en facturación podría ser "Módulo")
    consultorios = consultorios_por_area.get(factura.area, ['Módulo General'])
    idx = consultorio_index.get(factura.area, 0)
    consultorio = consultorios[idx]
    
    # Rotar el consultorio
    consultorio_index[factura.area] = (idx + 1) % len(consultorios)
    
    # Emitir evento de WebSocket
    socketio.emit('nuevo_turno_llamado', {
        'numero': factura.numero,
        'area': factura.area,
        'consultorio': consultorio,
        'nombre': factura.nombre,
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'es_rellamada': False,
        'tipo': 'factura',  # NUEVO: Identificar como factura
        'modulo': 'facturacion'
    })
    
    return redirect(url_for('facturacion_gestion'))

# MODIFICADO: Ahora requiere POST con observación
@app.route('/facturacion/atender/<int:id>', methods=['POST'])
@login_required
@role_required('admin', 'facturacion')
def facturacion_atender(id):
    factura = Factura.query.get_or_404(id)
    
    observacion = request.form.get('observacion', '').strip()
    if not observacion:
        flash('La observación es obligatoria al marcar como atendido', 'danger')
        return redirect(url_for('facturacion_gestion'))
    
    if len(observacion) > 500:
        observacion = observacion[:500]
    
    factura.estado = 'Atendido'
    factura.observaciones = observacion
    db.session.commit()
    
    flash(f'Factura {factura.numero} marcada como atendida', 'success')
    return redirect(url_for('facturacion_gestion'))

# MODIFICADO: Ahora requiere POST con observación
@app.route('/facturacion/no_atender/<int:id>', methods=['POST'])
@login_required
@role_required('admin', 'facturacion')
def facturacion_no_atender(id):
    factura = Factura.query.get_or_404(id)
    
    observacion = request.form.get('observacion', '').strip()
    if not observacion:
        flash('La observación es obligatoria al marcar como no atendido', 'danger')
        return redirect(url_for('facturacion_gestion'))
    
    if len(observacion) > 500:
        observacion = observacion[:500]
    
    factura.estado = 'No Atendido'
    factura.observaciones = observacion
    db.session.commit()
    
    flash(f'Factura {factura.numero} marcada como no atendida', 'warning')
    return redirect(url_for('facturacion_gestion'))

@app.route('/facturacion/rellamar/<int:id>')
@login_required
@role_required('admin', 'facturacion')
def facturacion_rellamar(id):
    """Volver a llamar una factura que ya fue llamada"""
    factura = Factura.query.get_or_404(id)
    
    if factura.estado != 'Llamado':
        flash('Solo se puede rellamar facturas que ya han sido llamadas', 'warning')
        return redirect(url_for('facturacion_gestion'))
    
    # Obtener consultorio (en facturación podría ser "Módulo")
    consultorios = consultorios_por_area.get(factura.area, ['Módulo General'])
    consultorio_idx = factura.id % len(consultorios)
    consultorio = consultorios[consultorio_idx]
    
    # Emitir evento de rellamada
    socketio.emit('nuevo_turno_llamado', {
        'numero': factura.numero,
        'area': factura.area,
        'consultorio': consultorio,
        'nombre': factura.nombre,
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'es_rellamada': True,
        'tipo': 'factura',  # NUEVO: Identificar como factura
        'modulo': 'facturacion'
    })
    
    flash(f'Factura {factura.numero} rellamada', 'info')
    return redirect(url_for('facturacion_gestion'))

@app.route('/facturacion/verificar_observacion/<int:id>')
@login_required
@role_required('admin', 'facturacion')
def facturacion_verificar_observacion(id):
    """Verificar si una factura tiene observación"""
    factura = Factura.query.get_or_404(id)
    tiene_observacion = bool(factura.observaciones and factura.observaciones.strip())
    return jsonify({'tiene_observacion': tiene_observacion})

@app.route('/facturacion/agregar_observacion', methods=['POST'])
@login_required
@role_required('admin', 'facturacion')
def facturacion_agregar_observacion():
    """Agregar observación a una factura"""
    factura_id = request.form['factura_id']
    observacion = request.form['observacion'].strip()
    
    factura = Factura.query.get_or_404(factura_id)
    
    if factura.observaciones and factura.observaciones.strip():
        return redirect(url_for('facturacion_gestion'))
    
    if not observacion:
        return redirect(url_for('facturacion_gestion'))
    
    if len(observacion) > 500:
        observacion = observacion[:500]
    
    factura.observaciones = observacion
    db.session.commit()
    
    return redirect(url_for('facturacion_gestion'))

# ========== RUTAS DE ADMINISTRACIÓN ==========

@app.route('/admin_panel')
@login_required
@role_required('admin', 'generador', 'facturacion', 'agendamiento')
def admin_panel():
    """Panel de administración para cambiar contraseñas y generar informes"""
    usuario = get_usuario_actual()
    
    # Obtener todos los usuarios (solo admin puede ver todos)
    if usuario.rol == 'admin':
        usuarios = Usuario.query.filter_by(activo=True).all()
    else:
        usuarios = [usuario]  # Solo puede cambiarse a sí mismo
    
    # Estadísticas del mes actual
    turnos_mes = 0
    facturas_mes = 0
    
    if usuario.rol == 'admin':
        # Estadísticas del mes actual
        hoy = datetime.now()
        primer_dia_mes = hoy.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        ultimo_dia_mes = (hoy.replace(day=1) + timedelta(days=32)).replace(day=1) - timedelta(seconds=1)
        
        turnos_mes = Turno.query.filter(
            Turno.fecha_creacion >= primer_dia_mes,
            Turno.fecha_creacion <= ultimo_dia_mes
        ).count()
        
        facturas_mes = Factura.query.filter(
            Factura.fecha_creacion >= primer_dia_mes,
            Factura.fecha_creacion <= ultimo_dia_mes
        ).count()
    
    # Obtener mes actual en español
    meses_es = [
        'Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio',
        'Julio', 'Agusto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre'
    ]
    mes_actual = datetime.now().month
    mes_actual_nombre = meses_es[mes_actual - 1]
    
    # Obtener el año actual para mostrar en el template
    año_actual = datetime.now().year
    
    return render_template('admin_panel.html',
                         usuario=usuario,
                         usuarios=usuarios,
                         turnos_mes=turnos_mes,
                         facturas_mes=facturas_mes,
                         mes_actual_nombre=mes_actual_nombre,
                         año_actual=año_actual,
                         fecha_hoy=datetime.now().strftime('%Y-%m-%d'))

@app.route('/cambiar_password', methods=['POST'])
@login_required
def cambiar_password():
    """Cambiar contraseña de un usuario"""
    usuario_actual = get_usuario_actual()
    username = request.form['username']
    nueva_password = request.form['nueva_password']
    confirmar_password = request.form['confirmar_password']
    
    # Validaciones
    if not nueva_password or not confirmar_password:
        flash('Debe completar todos los campos', 'danger')
        return redirect(url_for('admin_panel'))
    
    if nueva_password != confirmar_password:
        flash('Las contraseñas no coinciden', 'danger')
        return redirect(url_for('admin_panel'))
    
    if len(nueva_password) < 6:
        flash('La contraseña debe tener al menos 6 caracteres', 'danger')
        return redirect(url_for('admin_panel'))
    
    # Buscar usuario
    usuario_a_cambiar = Usuario.query.filter_by(username=username).first()
    if not usuario_a_cambiar:
        flash('Usuario no encontrado', 'danger')
        return redirect(url_for('admin_panel'))
    
    # Verificar permisos
    if usuario_actual.rol != 'admin' and usuario_actual.username != username:
        flash('No tiene permisos para cambiar la contraseña de otro usuario', 'danger')
        return redirect(url_for('admin_panel'))
    
    # MODIFICADO: Ahora generamos hash con bcrypt
    hashed_password = bcrypt.generate_password_hash(nueva_password).decode('utf-8')
    usuario_a_cambiar.password_hash = hashed_password
    db.session.commit()
    
    flash(f'Contraseña cambiada exitosamente para {usuario_a_cambiar.nombre}', 'success')
    return redirect(url_for('admin_panel'))

@app.route('/generar_informe_excel', methods=['POST'])
@login_required
@role_required('admin')
def generar_informe_excel():
    """Generar informe en Excel - SOLO MES ACTUAL"""
    import io
    import pandas as pd
    
    print(f"DEBUG: Generando informe del mes actual...")
    
    # Solo procesamos el mes actual
    hoy = datetime.now()
    primer_dia_mes = hoy.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    ultimo_dia_mes = (hoy.replace(day=1) + timedelta(days=32)).replace(day=1) - timedelta(seconds=1)
    
    print(f"DEBUG: Rango mes actual: {primer_dia_mes} a {ultimo_dia_mes}")
    
    # Crear DataFrame vacío
    data = []
    
    # Obtener turnos del mes
    turnos_mes = Turno.query.filter(
        Turno.fecha_creacion >= primer_dia_mes,
        Turno.fecha_creacion <= ultimo_dia_mes
    ).all()
    
    print(f"DEBUG: Turnos en mes: {len(turnos_mes)}")
    
    for turno in turnos_mes:
        data.append({
            'Tipo': 'Turno',
            'Número': turno.numero,
            'Cédula': turno.cedula,
            'Nombre': turno.nombre,
            'Área': turno.area,
            'Fecha': turno.fecha_creacion.strftime('%Y-%m-%d %H:%M:%S'),
            'Estado': turno.estado,
            'Observaciones': turno.observaciones or ''
        })
    
    # Obtener facturas del mes
    facturas_mes = Factura.query.filter(
        Factura.fecha_creacion >= primer_dia_mes,
        Factura.fecha_creacion <= ultimo_dia_mes
    ).all()
    
    print(f"DEBUG: Facturas en mes: {len(facturas_mes)}")
    
    for factura in facturas_mes:
        data.append({
            'Tipo': 'Facturación',
            'Número': factura.numero,
            'Cédula': factura.cedula,  # Usamos el mismo nombre de columna que para turnos
            'Nombre': factura.nombre,   # Usamos el mismo nombre de columna que para turnos
            'Área': factura.area,
            'Fecha': factura.fecha_creacion.strftime('%Y-%m-%d %H:%M:%S'),
            'Estado': factura.estado,
            'Observaciones': factura.observaciones or ''
        })
    
    # Obtener mes actual en español para el nombre del archivo
    meses_es = [
        'Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio',
        'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre'
    ]
    mes_actual_nombre = meses_es[hoy.month - 1]
    nombre_archivo = f'informe_{hoy.strftime("%Y_%m")}_{mes_actual_nombre}.xlsx'
    
    print(f"DEBUG: Total de registros: {len(data)}")
    
    # Crear DataFrame y exportar a Excel
    if data:
        try:
            df = pd.DataFrame(data)
            print(f"DEBUG: DataFrame creado, shape: {df.shape}")
            
            # Crear resumen
            resumen_data = []
            if data:
                total_turnos = sum(1 for d in data if d['Tipo'] == 'Turno')
                total_facturas = sum(1 for d in data if d['Tipo'] == 'Facturación')
                atendidos = sum(1 for d in data if d['Estado'] == 'Atendido')
                no_atendidos = sum(1 for d in data if d['Estado'] == 'No Atendido')
                pendientes = sum(1 for d in data if d['Estado'] == 'Pendiente')
                llamados = sum(1 for d in data if d['Estado'] == 'Llamado')
                
                resumen_data.append({
                    'Métrica': 'Total Turnos',
                    'Valor': total_turnos
                })
                resumen_data.append({
                    'Métrica': 'Total Facturas',
                    'Valor': total_facturas
                })
                resumen_data.append({
                    'Métrica': 'Total General',
                    'Valor': len(data)
                })
                resumen_data.append({
                    'Métrica': 'Atendidos',
                    'Valor': atendidos
                })
                resumen_data.append({
                    'Métrica': 'No Atendidos',
                    'Valor': no_atendidos
                })
                resumen_data.append({
                    'Métrica': 'Pendientes',
                    'Valor': pendientes
                })
                resumen_data.append({
                    'Métrica': 'Llamados',
                    'Valor': llamados
                })
                resumen_data.append({
                    'Métrica': 'Porcentaje Atención',
                    'Valor': f"{(atendidos/len(data)*100 if len(data) > 0 else 0):.1f}%"
                })
            
            resumen_df = pd.DataFrame(resumen_data)
            print(f"DEBUG: Resumen creado, shape: {resumen_df.shape}")
            
            # Crear archivo Excel en memoria
            output = io.BytesIO()
            with pd.ExcelWriter(output, engine='openpyxl') as writer:
                df.to_excel(writer, sheet_name='Detalle', index=False)
                resumen_df.to_excel(writer, sheet_name='Resumen', index=False)
                
                # Ajustar ancho de columnas
                for sheet in writer.sheets:
                    worksheet = writer.sheets[sheet]
                    for column in worksheet.columns:
                        max_length = 0
                        column_letter = column[0].column_letter
                        for cell in column:
                            try:
                                if len(str(cell.value)) > max_length:
                                    max_length = len(str(cell.value))
                            except:
                                pass
                        adjusted_width = min(max_length + 2, 50)
                        worksheet.column_dimensions[column_letter].width = adjusted_width
            
            output.seek(0)
            print(f"DEBUG: Archivo Excel creado, tamaño: {len(output.getvalue())} bytes")
            
            return send_file(
                output,
                mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                as_attachment=True,
                download_name=nombre_archivo
            )
        except Exception as e:
            print(f"DEBUG: Error al generar Excel: {str(e)}")
            flash(f'Error al generar el archivo Excel: {str(e)}', 'danger')
            return redirect(url_for('admin_panel'))
    else:
        print(f"DEBUG: No hay datos para el mes actual")
        flash(f'No hay datos para el mes de {mes_actual_nombre}. Genera turnos y facturas primero.', 'info')
        return redirect(url_for('admin_panel'))

# ========== WEBSOCKET EVENTS ==========

@socketio.on('connect')
def handle_connect():
    print(f'📺 Cliente TV conectado: {request.sid}')
    emit('connected', {'message': 'Conectado a pantalla TV'})

@socketio.on('disconnect')
def handle_disconnect():
    print(f'📺 Cliente TV desconectado: {request.sid}')

# ========== INICIALIZACIÓN ==========

with app.app_context():
    # Crear todas las tablas usando el método correcto
    db.create_all()
    
    # Crear usuarios iniciales
    crear_usuarios_iniciales()
    
    print("✅ Sistema inicializado correctamente!")
    print("✅ Bases de datos creadas exitosamente!")
    print("✅ Usuarios iniciales creados!")

if __name__ == '__main__':
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)