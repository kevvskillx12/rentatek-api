require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const SECRET = process.env.JWT_SECRET;
if (!SECRET) { console.error('Falta JWT_SECRET en las variables de entorno'); process.exit(1); }

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: false } : false,
});

const ESTADOS = ['disponible', 'por_liberar', 'rentada'];
const app = express();
app.use(cors());
app.use(express.json());

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const sign = (u) => jwt.sign({ id: u.id, rol: u.rol }, SECRET, { expiresIn: '7d' });
const pub = (u) => ({ id: u.id, nombre: u.nombre, email: u.email, rol: u.rol, empresa: u.empresa });

// Middleware JWT; auth('proveedor') restringe por rol.
function auth(...roles) {
  return (req, res, next) => {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    try { req.user = jwt.verify(token, SECRET); }
    catch { return res.status(401).json({ error: 'Sesión inválida o expirada' }); }
    if (roles.length && !roles.includes(req.user.rol)) return res.status(403).json({ error: 'No autorizado' });
    next();
  };
}

app.get('/health', (_req, res) => res.json({ ok: true }));

// ---------- Auth ----------
app.post('/auth/register', wrap(async (req, res) => {
  const { nombre, email, password, rol, empresa } = req.body;
  if (!nombre || !email || !password || !['cliente', 'proveedor'].includes(rol))
    return res.status(400).json({ error: 'Datos incompletos' });
  if (password.length < 6)
    return res.status(400).json({ error: 'La contraseña debe tener al menos 6 caracteres' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      'INSERT INTO usuarios (nombre, email, password_hash, rol, empresa) VALUES ($1,$2,$3,$4,$5) RETURNING *',
      [nombre.trim(), email.trim().toLowerCase(), hash, rol, empresa || null]);
    res.status(201).json({ token: sign(rows[0]), user: pub(rows[0]) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ese correo ya está registrado' });
    throw e;
  }
}));

app.post('/auth/login', wrap(async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await pool.query('SELECT * FROM usuarios WHERE email = $1', [String(email || '').trim().toLowerCase()]);
  const u = rows[0];
  if (!u || !(await bcrypt.compare(String(password || ''), u.password_hash)))
    return res.status(401).json({ error: 'Correo o contraseña incorrectos' });
  res.json({ token: sign(u), user: pub(u) });
}));

// ---------- Maquinaria ----------
const SEL = `SELECT m.id, m.proveedor_id, m.nombre, m.categoria, m.ciudad, m.precio_dia,
  m.descripcion, m.specs, m.estado, m.destacado, (m.foto IS NOT NULL) AS tiene_foto, m.foto_v, COALESCE(NULLIF(u.empresa, ''), u.nombre) AS proveedor
  FROM maquinaria m JOIN usuarios u ON u.id = m.proveedor_id`;

app.get('/maquinaria', wrap(async (_req, res) => {
  res.json((await pool.query(`${SEL} ORDER BY m.destacado DESC, m.id DESC`)).rows);
}));

app.post('/maquinaria', auth('proveedor'), wrap(async (req, res) => {
  const { nombre, categoria, ciudad, precio_dia, descripcion = '', specs = {}, estado = 'disponible', destacado = false } = req.body;
  if (!nombre || !categoria || !ciudad || !(Number(precio_dia) > 0) || !ESTADOS.includes(estado))
    return res.status(400).json({ error: 'Datos del equipo incompletos o inválidos' });
  const ins = await pool.query(
    'INSERT INTO maquinaria (proveedor_id, nombre, categoria, ciudad, precio_dia, descripcion, specs, estado, destacado) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id',
    [req.user.id, nombre.trim(), categoria, ciudad.trim(), Number(precio_dia), descripcion, specs, estado, !!destacado]);
  const { rows } = await pool.query(`${SEL} WHERE m.id = $1`, [ins.rows[0].id]);
  res.status(201).json(rows[0]);
}));

// Editar un equipo propio (incluye destacar).
app.put('/maquinaria/:id', auth('proveedor'), wrap(async (req, res) => {
  const { nombre, categoria, ciudad, precio_dia, descripcion = '', specs = {}, estado, destacado = false } = req.body;
  if (!nombre || !categoria || !ciudad || !(Number(precio_dia) > 0) || !ESTADOS.includes(estado))
    return res.status(400).json({ error: 'Datos del equipo incompletos o inválidos' });
  const r = await pool.query(
    `UPDATE maquinaria SET nombre=$1, categoria=$2, ciudad=$3, precio_dia=$4, descripcion=$5,
       specs=$6, estado=$7, destacado=$8 WHERE id=$9 AND proveedor_id=$10`,
    [nombre.trim(), categoria, ciudad.trim(), Number(precio_dia), descripcion, specs, estado, !!destacado, req.params.id, req.user.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Equipo no encontrado' });
  res.json({ ok: true });
}));

// Eliminar un equipo propio (sus solicitudes se borran en cascada).
app.delete('/maquinaria/:id', auth('proveedor'), wrap(async (req, res) => {
  const r = await pool.query('DELETE FROM maquinaria WHERE id = $1 AND proveedor_id = $2', [req.params.id, req.user.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Equipo no encontrado' });
  res.json({ ok: true });
}));

// Foto del equipo: se guarda en PostgreSQL (BYTEA). Se envía la imagen cruda (JPG/PNG/WEBP).
app.put('/maquinaria/:id/foto', auth('proveedor'), express.raw({ type: 'image/*', limit: '4mb' }), wrap(async (req, res) => {
  const b = req.body;
  if (!Buffer.isBuffer(b) || b.length < 12) return res.status(400).json({ error: 'Imagen inválida' });
  const tipo = b[0] === 0xff && b[1] === 0xd8 ? 'image/jpeg'
    : b.subarray(1, 4).toString() === 'PNG' ? 'image/png'
    : b.subarray(8, 12).toString() === 'WEBP' ? 'image/webp' : null;
  if (!tipo) return res.status(415).json({ error: 'Formato no soportado (usa JPG, PNG o WEBP)' });
  const r = await pool.query(
    'UPDATE maquinaria SET foto = $1, foto_tipo = $2, foto_v = foto_v + 1 WHERE id = $3 AND proveedor_id = $4',
    [b, tipo, req.params.id, req.user.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Equipo no encontrado' });
  res.json({ ok: true });
}));

// Pública: se usa directo en <img src> o Image.network. La URL lleva ?v= para refrescar la caché.
app.get('/maquinaria/:id/foto', wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT foto, foto_tipo FROM maquinaria WHERE id = $1', [req.params.id]);
  if (!rows[0] || !rows[0].foto) return res.status(404).json({ error: 'Sin foto' });
  res.set({ 'Content-Type': rows[0].foto_tipo, 'Cache-Control': 'public, max-age=31536000, immutable' }).send(rows[0].foto);
}));

app.patch('/maquinaria/:id/estado', auth('proveedor'), wrap(async (req, res) => {
  if (!ESTADOS.includes(req.body.estado)) return res.status(400).json({ error: 'Estado inválido' });
  const r = await pool.query(
    'UPDATE maquinaria SET estado = $1 WHERE id = $2 AND proveedor_id = $3',
    [req.body.estado, req.params.id, req.user.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Equipo no encontrado' });
  res.json({ ok: true });
}));

// ---------- Solicitudes (contacto cliente -> proveedor) ----------
app.post('/solicitudes', auth('cliente'), wrap(async (req, res) => {
  const { maquina_id, nombre_contacto, telefono, dias = 1, mensaje = '' } = req.body;
  if (!maquina_id || !nombre_contacto || !telefono)
    return res.status(400).json({ error: 'Datos de contacto incompletos' });
  const m = await pool.query('SELECT estado FROM maquinaria WHERE id = $1', [maquina_id]);
  if (!m.rowCount) return res.status(404).json({ error: 'Equipo no encontrado' });
  if (m.rows[0].estado === 'rentada') return res.status(409).json({ error: 'El equipo ya está rentado' });
  await pool.query(
    'INSERT INTO solicitudes (maquina_id, cliente_id, nombre_contacto, telefono, dias, mensaje) VALUES ($1,$2,$3,$4,$5,$6)',
    [maquina_id, req.user.id, nombre_contacto.trim(), telefono.trim(), Math.max(1, parseInt(dias) || 1), mensaje]);
  res.status(201).json({ ok: true });
}));

// Cliente: sus solicitudes. Proveedor: las recibidas en sus equipos.
app.get('/solicitudes', auth(), wrap(async (req, res) => {
  const col = req.user.rol === 'proveedor' ? 'm.proveedor_id' : 's.cliente_id';
  const { rows } = await pool.query(
    `SELECT s.id, s.nombre_contacto, s.telefono, s.dias, s.mensaje, s.estado, s.created_at,
            m.nombre AS maquina, COALESCE(NULLIF(u.empresa, ''), u.nombre) AS proveedor
     FROM solicitudes s
     JOIN maquinaria m ON m.id = s.maquina_id
     JOIN usuarios u ON u.id = m.proveedor_id
     WHERE ${col} = $1 ORDER BY s.id DESC`, [req.user.id]);
  res.json(rows);
}));

// Proveedor: aceptar o rechazar una solicitud. Al aceptar, el equipo pasa a "rentada".
app.patch('/solicitudes/:id/estado', auth('proveedor'), wrap(async (req, res) => {
  const { estado } = req.body;
  if (!['aceptada', 'rechazada'].includes(estado)) return res.status(400).json({ error: 'Estado inválido' });
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const r = await db.query(
      `UPDATE solicitudes s SET estado = $1 FROM maquinaria m
       WHERE s.id = $2 AND s.maquina_id = m.id AND m.proveedor_id = $3
       RETURNING s.maquina_id`, [estado, req.params.id, req.user.id]);
    if (!r.rowCount) {
      await db.query('ROLLBACK');
      return res.status(404).json({ error: 'Solicitud no encontrada' });
    }
    if (estado === 'aceptada')
      await db.query("UPDATE maquinaria SET estado = 'rentada' WHERE id = $1", [r.rows[0].maquina_id]);
    await db.query('COMMIT');
    res.json({ ok: true });
  } catch (e) {
    await db.query('ROLLBACK');
    throw e;
  } finally {
    db.release();
  }
}));

app.use((err, _req, res, _next) => {
  if (err.status === 413) return res.status(413).json({ error: 'La imagen es demasiado grande (máx. 4 MB)' });
  if (err.status === 400) return res.status(400).json({ error: 'Petición inválida' });
  console.error(err);
  res.status(500).json({ error: 'Error del servidor' });
});

const port = process.env.PORT || 3000;
pool.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'))
  .then(() => app.listen(port, () => console.log(`Rentatek API en puerto ${port}`)))
  .catch((e) => { console.error('No se pudo conectar/crear el esquema:', e.message); process.exit(1); });
