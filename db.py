"""Base de datos SQLite, secretos locales y filtros de CFDI."""
import os
import sqlite3
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet

DATA_DIR = Path(os.environ.get("CFDI_DATA_DIR") or (Path(__file__).parent / "data"))
DB_PATH = DATA_DIR / "cfdi.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS rfcs (
    id INTEGER PRIMARY KEY,
    rfc TEXT NOT NULL UNIQUE,
    nombre TEXT,
    cer BLOB NOT NULL,
    key BLOB NOT NULL,
    pwd_enc BLOB NOT NULL,
    ciec_enc BLOB,
    vigencia_hasta TEXT,
    activo INTEGER NOT NULL DEFAULT 1,
    creado TEXT NOT NULL
);

-- Registro mensual: una fila por RFC, dirección (emitidos/recibidos), año y mes.
CREATE TABLE IF NOT EXISTS periodos (
    id INTEGER PRIMARY KEY,
    rfc_id INTEGER NOT NULL REFERENCES rfcs(id) ON DELETE CASCADE,
    direccion TEXT NOT NULL CHECK (direccion IN ('emitidos','recibidos')),
    anio INTEGER NOT NULL,
    mes INTEGER NOT NULL,
    estado TEXT NOT NULL DEFAULT 'pendiente',
    mensaje TEXT,
    actualizado TEXT,
    UNIQUE (rfc_id, direccion, anio, mes)
);

-- Solicitudes hechas al SAT (un periodo puede tener varias si se divide el rango).
CREATE TABLE IF NOT EXISTS solicitudes (
    id INTEGER PRIMARY KEY,
    periodo_id INTEGER NOT NULL REFERENCES periodos(id) ON DELETE CASCADE,
    id_solicitud TEXT,
    fecha_ini TEXT,
    fecha_fin TEXT,
    estado INTEGER NOT NULL DEFAULT 0,
    cod_estatus TEXT,
    mensaje TEXT,
    num_cfdis INTEGER NOT NULL DEFAULT 0,
    paquetes TEXT NOT NULL DEFAULT '[]',
    paquetes_hechos TEXT NOT NULL DEFAULT '[]',
    intentos INTEGER NOT NULL DEFAULT 0,
    terminal INTEGER NOT NULL DEFAULT 0,
    archivada INTEGER NOT NULL DEFAULT 0,
    creada TEXT NOT NULL,
    ultima_verificacion TEXT
);

CREATE TABLE IF NOT EXISTS cfdis (
    rfc_id INTEGER NOT NULL REFERENCES rfcs(id) ON DELETE CASCADE,
    direccion TEXT NOT NULL CHECK (direccion IN ('emitidos','recibidos')),
    uuid TEXT NOT NULL,
    version TEXT, serie TEXT, folio TEXT,
    fecha TEXT NOT NULL,
    anio INTEGER NOT NULL,
    mes INTEGER NOT NULL,
    tipo_comprobante TEXT,
    forma_pago TEXT, metodo_pago TEXT,
    moneda TEXT, tipo_cambio REAL,
    subtotal REAL, descuento REAL, total REAL, total_mxn REAL,
    emisor_rfc TEXT, emisor_nombre TEXT, emisor_regimen TEXT,
    receptor_rfc TEXT, receptor_nombre TEXT, receptor_regimen TEXT,
    uso_cfdi TEXT,
    iva_trasladado REAL, ieps_trasladado REAL, iva_retenido REAL, isr_retenido REAL,
    total_trasladados REAL, total_retenidos REAL,
    complementos TEXT,
    xml BLOB NOT NULL,
    origen TEXT NOT NULL DEFAULT 'sat',
    creado TEXT NOT NULL,
    PRIMARY KEY (rfc_id, direccion, uuid)
);
CREATE INDEX IF NOT EXISTS ix_cfdis_periodo ON cfdis (rfc_id, direccion, anio, mes);
CREATE INDEX IF NOT EXISTS ix_cfdis_fecha ON cfdis (fecha);
CREATE INDEX IF NOT EXISTS ix_cfdis_emisor ON cfdis (emisor_rfc);
CREATE INDEX IF NOT EXISTS ix_cfdis_receptor ON cfdis (receptor_rfc);
CREATE INDEX IF NOT EXISTS ix_sol_periodo ON solicitudes (periodo_id);
"""


def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db():
    conn = connect()
    conn.executescript(SCHEMA)
    # Migración: bases creadas antes de existir la clave CIEC.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(rfcs)")}
    if "ciec_enc" not in cols:
        conn.execute("ALTER TABLE rfcs ADD COLUMN ciec_enc BLOB")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------- secretos locales

def _secret_file(name, maker):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / name
    if not path.exists():
        path.write_bytes(maker())
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path.read_bytes()


def fernet():
    return Fernet(_secret_file("secret.key", Fernet.generate_key))


def flask_secret():
    return _secret_file("flask.secret", lambda: os.urandom(32))


def encrypt_pwd(pwd: str) -> bytes:
    return fernet().encrypt(pwd.encode("utf-8"))


def decrypt_pwd(token: bytes) -> str:
    return fernet().decrypt(token).decode("utf-8")


# ---------------------------------------------------------------- filtros de CFDI

LIST_COLS = ("c.rfc_id, r.rfc AS rfc_propio, c.direccion, c.uuid, c.version, c.serie, c.folio, c.fecha, "
             "c.anio, c.mes, c.tipo_comprobante, c.forma_pago, c.metodo_pago, c.moneda, c.tipo_cambio, "
             "c.subtotal, c.descuento, c.total, c.total_mxn, c.emisor_rfc, c.emisor_nombre, "
             "c.emisor_regimen, c.receptor_rfc, c.receptor_nombre, c.receptor_regimen, c.uso_cfdi, "
             "c.iva_trasladado, c.ieps_trasladado, c.iva_retenido, c.isr_retenido, c.total_trasladados, "
             "c.total_retenidos, c.complementos, c.origen")

SORTS = {"fecha": "c.fecha", "total": "c.total_mxn", "emisor": "c.emisor_nombre",
         "receptor": "c.receptor_nombre", "tipo": "c.tipo_comprobante"}


def _like(v):
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _float(v):
    try:
        return float(str(v).replace(",", ""))
    except (TypeError, ValueError):
        return None


def build_where(a):
    """a: cualquier objeto con .get (request.args, dict). Devuelve (sql_where, params)."""
    w, p = [], []

    def eq(col, key, conv=lambda x: x):
        v = a.get(key)
        if v not in (None, ""):
            v = conv(v)
            if v is not None:
                w.append("%s = ?" % col)
                p.append(v)

    eq("c.rfc_id", "rfc_id", _int)
    eq("c.direccion", "direccion")
    eq("c.anio", "anio", _int)
    eq("c.mes", "mes", _int)
    eq("c.tipo_comprobante", "tipo")
    eq("c.moneda", "moneda")
    eq("c.metodo_pago", "metodo_pago")
    eq("c.uso_cfdi", "uso_cfdi")

    if a.get("desde"):
        w.append("c.fecha >= ?")
        p.append(a.get("desde") + "T00:00:00")
    if a.get("hasta"):
        w.append("c.fecha <= ?")
        p.append(a.get("hasta") + "T23:59:59")
    for key, cols in (("emisor", ("c.emisor_rfc", "c.emisor_nombre")),
                      ("receptor", ("c.receptor_rfc", "c.receptor_nombre"))):
        v = (a.get(key) or "").strip()
        if v:
            w.append("(%s)" % " OR ".join("%s LIKE ? ESCAPE '\\'" % c for c in cols))
            p.extend([_like(v)] * len(cols))
    v = (a.get("uuid") or "").strip()
    if v:
        w.append("c.uuid LIKE ? ESCAPE '\\'")
        p.append(_like(v.upper()))
    v = (a.get("complemento") or "").strip()
    if v:
        w.append("c.complementos LIKE ? ESCAPE '\\'")
        p.append(_like(v))
    mn, mx = _float(a.get("min_total")), _float(a.get("max_total"))
    if mn is not None:
        w.append("c.total_mxn >= ?")
        p.append(mn)
    if mx is not None:
        w.append("c.total_mxn <= ?")
        p.append(mx)
    q = (a.get("q") or "").strip()
    if q:
        cols = ("c.uuid", "c.emisor_rfc", "c.emisor_nombre", "c.receptor_rfc", "c.receptor_nombre",
                "c.serie", "c.folio")
        w.append("(%s)" % " OR ".join("%s LIKE ? ESCAPE '\\'" % c for c in cols))
        p.extend([_like(q)] * len(cols))
    return (" WHERE " + " AND ".join(w)) if w else "", p


def order_by(a):
    col = SORTS.get(a.get("orden"), "c.fecha")
    return " ORDER BY %s %s, c.uuid" % (col, "ASC" if a.get("dir") == "asc" else "DESC")
