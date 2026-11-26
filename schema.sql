CREATE TABLE IF NOT EXISTS usuarios (
  id SERIAL PRIMARY KEY,
  nombre TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  rol TEXT NOT NULL CHECK (rol IN ('cliente', 'proveedor')),
  empresa TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS maquinaria (
  id SERIAL PRIMARY KEY,
  proveedor_id INT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  nombre TEXT NOT NULL,
  categoria TEXT NOT NULL,
  ciudad TEXT NOT NULL,
  precio_dia NUMERIC(10,2) NOT NULL CHECK (precio_dia > 0),
  descripcion TEXT DEFAULT '',
  specs JSONB DEFAULT '{}',
  estado TEXT NOT NULL DEFAULT 'disponible' CHECK (estado IN ('disponible', 'por_liberar', 'rentada')),
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS solicitudes (
  id SERIAL PRIMARY KEY,
  maquina_id INT NOT NULL REFERENCES maquinaria(id) ON DELETE CASCADE,
  cliente_id INT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  nombre_contacto TEXT NOT NULL,
  telefono TEXT NOT NULL,
  dias INT NOT NULL DEFAULT 1,
  mensaje TEXT DEFAULT '',
  estado TEXT NOT NULL DEFAULT 'pendiente',
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_maquinaria_proveedor ON maquinaria(proveedor_id);
CREATE INDEX IF NOT EXISTS idx_solicitudes_cliente ON solicitudes(cliente_id);

ALTER TABLE maquinaria ADD COLUMN IF NOT EXISTS destacado BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE maquinaria ADD COLUMN IF NOT EXISTS foto BYTEA;
ALTER TABLE maquinaria ADD COLUMN IF NOT EXISTS foto_tipo TEXT;
ALTER TABLE maquinaria ADD COLUMN IF NOT EXISTS foto_v INT NOT NULL DEFAULT 0;
