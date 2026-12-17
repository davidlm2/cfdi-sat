"""Orquestación: solicitar al SAT por mes, verificar, descargar paquetes e ingerir los XML."""
import io
import json
import logging
import queue
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone

import db
from cfdi_parser import CfdiError, parse_cfdi
from fiel import Fiel, FielError
from sat_client import SatClient, SatError

log = logging.getLogger("cfdi.sync")

MX = timezone(timedelta(hours=-6))  # Ciudad de México (sin horario de verano desde 2022)
POLL_EVERY = 60            # segundos entre verificaciones de una misma solicitud
MAX_XML_BYTES = 10 * 1024 * 1024
MAX_INTENTOS_DESCARGA = 5  # el SAT permite bajar cada paquete solo 2 veces

JOBS = queue.Queue()
_LOCK = threading.Lock()
_CLIENTS = {}


# ---------------------------------------------------------------- clientes SAT

def forget_client(rfc_id):
    _CLIENTS.pop(rfc_id, None)


def get_client(conn, rfc_id) -> SatClient:
    if rfc_id not in _CLIENTS:
        r = conn.execute("SELECT * FROM rfcs WHERE id = ?", (rfc_id,)).fetchone()
        if r is None or not r["cer"] or not r["key"] or not r["pwd_enc"]:
            raise FielError("Este RFC no tiene e.firma guardada; la descarga del SAT la necesita.")
        fiel = Fiel(bytes(r["cer"]), bytes(r["key"]), db.decrypt_pwd(bytes(r["pwd_enc"])))
        _CLIENTS[rfc_id] = SatClient(fiel, r["rfc"])
    return _CLIENTS[rfc_id]


# ---------------------------------------------------------------- ingesta de XML

def ingest_xml(conn, rfc_row, xml_bytes, origen, direccion=None):
    """Guarda un CFDI. Devuelve 'nuevo' o 'duplicado'. Lanza CfdiError si no es válido o no es del RFC."""
    d = parse_cfdi(xml_bytes)
    rfc = rfc_row["rfc"]
    if direccion is None:
        if d["emisor_rfc"] == rfc:
            direccion = "emitidos"
        elif d["receptor_rfc"] == rfc:
            direccion = "recibidos"
        else:
            raise CfdiError("no pertenece al RFC %s (emisor %s, receptor %s)"
                            % (rfc, d["emisor_rfc"], d["receptor_rfc"]))
    row = dict(d, rfc_id=rfc_row["id"], direccion=direccion, xml=xml_bytes, origen=origen,
               creado=db.now_iso())
    cols = list(row)
    cur = conn.execute("INSERT OR IGNORE INTO cfdis (%s) VALUES (%s)" % (",".join(cols), ",".join("?" * len(cols))),
                       [row[c] for c in cols])
    return "nuevo" if cur.rowcount else "duplicado"


def ingest_zip(conn, rfc_row, data: bytes, origen, direccion=None):
    stats = {"nuevos": 0, "duplicados": 0, "omitidos": 0, "errores": []}
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        stats["errores"].append("El archivo no es un ZIP válido.")
        return stats
    for info in z.infolist():
        if info.is_dir() or not info.filename.lower().endswith(".xml"):
            stats["omitidos"] += 1
            continue
        if info.file_size > MAX_XML_BYTES:
            stats["errores"].append("%s: archivo demasiado grande" % info.filename)
            continue
        try:
            res = ingest_xml(conn, rfc_row, z.read(info), origen, direccion)
            stats["nuevos" if res == "nuevo" else "duplicados"] += 1
        except CfdiError as e:
            stats["errores"].append("%s: %s" % (info.filename.split("/")[-1], e))
    conn.commit()
    return stats


# ---------------------------------------------------------------- planeación

def month_range(anio, mes):
    ini = datetime(anio, mes, 1)
    fin = datetime(anio + (mes == 12), mes % 12 + 1, 1) - timedelta(seconds=1)
    limite = datetime.now(MX).replace(tzinfo=None, microsecond=0) - timedelta(minutes=2)
    if ini >= limite:
        return None
    return ini, min(fin, limite)


def programar(conn, rfc_ids, direcciones, anio, meses, forzar=False):
    """Crea/actualiza los periodos y encola su solicitud. Devuelve cuántos se encolaron."""
    n = 0
    for rfc_id in rfc_ids:
        for direccion in direcciones:
            for mes in meses:
                if month_range(anio, mes) is None:
                    continue
                conn.execute("INSERT OR IGNORE INTO periodos (rfc_id, direccion, anio, mes, actualizado) "
                             "VALUES (?,?,?,?,?)", (rfc_id, direccion, anio, mes, db.now_iso()))
                p = conn.execute("SELECT id, estado FROM periodos WHERE rfc_id=? AND direccion=? AND anio=? "
                                 "AND mes=?", (rfc_id, direccion, anio, mes)).fetchone()
                if p["estado"] in ("en_cola", "solicitado"):
                    continue
                if p["estado"] in ("descargado", "sin_cfdis") and not forzar:
                    continue
                conn.execute("UPDATE periodos SET estado='en_cola', mensaje=NULL, actualizado=? WHERE id=?",
                             (db.now_iso(), p["id"]))
                JOBS.put(("solicitar", p["id"]))
                n += 1
    conn.commit()
    return n


def _set_periodo(conn, periodo_id, estado, mensaje=None):
    conn.execute("UPDATE periodos SET estado=?, mensaje=?, actualizado=? WHERE id=?",
                 (estado, mensaje, db.now_iso(), periodo_id))
    conn.commit()


def refresh_periodo(conn, periodo_id):
    sols = conn.execute("SELECT * FROM solicitudes WHERE periodo_id=? AND archivada=0", (periodo_id,)).fetchall()
    if not sols:
        return
    if any(not s["terminal"] for s in sols):
        _set_periodo(conn, periodo_id, "solicitado")
        return
    malas = [s for s in sols if s["estado"] != 3]
    if malas:
        m = malas[0]
        _set_periodo(conn, periodo_id, "error", "%s %s" % (m["cod_estatus"] or "", m["mensaje"] or "").strip())
    elif sum(s["num_cfdis"] for s in sols) == 0:
        _set_periodo(conn, periodo_id, "sin_cfdis", "El SAT no encontró CFDIs en este periodo.")
    else:
        _set_periodo(conn, periodo_id, "descargado")


def _nueva_solicitud(conn, periodo_id, ini, fin, id_sat, estado, cod, msg, terminal):
    conn.execute(
        "INSERT INTO solicitudes (periodo_id, id_solicitud, fecha_ini, fecha_fin, estado, cod_estatus, mensaje, "
        "terminal, creada) VALUES (?,?,?,?,?,?,?,?,?)",
        (periodo_id, id_sat, ini.isoformat(), fin.isoformat(), estado, cod, msg, terminal, db.now_iso()))


def _solicitar_rango(conn, client, per, ini, fin, depth=0):
    r = client.solicitar(per["direccion"], ini, fin)
    cod = r["cod_estatus"]
    if cod == "5000" and r["id_solicitud"]:
        _nueva_solicitud(conn, per["id"], ini, fin, r["id_solicitud"], 1, cod, r["mensaje"], 0)
    elif cod == "5003" and depth < 6 and (fin - ini) > timedelta(hours=2):
        # Demasiados CFDIs para una solicitud: se parte el rango a la mitad.
        mid = (ini + (fin - ini) / 2).replace(microsecond=0)
        _solicitar_rango(conn, client, per, ini, mid, depth + 1)
        _solicitar_rango(conn, client, per, mid + timedelta(seconds=1), fin, depth + 1)
    else:
        _nueva_solicitud(conn, per["id"], ini, fin, r["id_solicitud"], 4, cod, r["mensaje"], 1)


def job_solicitar(conn, periodo_id):
    per = conn.execute("SELECT * FROM periodos WHERE id=?", (periodo_id,)).fetchone()
    if per is None:
        return
    rango = month_range(per["anio"], per["mes"])
    if rango is None:
        _set_periodo(conn, periodo_id, "pendiente", "El mes aún no comienza.")
        return
    conn.execute("UPDATE solicitudes SET archivada=1 WHERE periodo_id=? AND terminal=1", (periodo_id,))
    try:
        client = get_client(conn, per["rfc_id"])
        _solicitar_rango(conn, client, per, *rango)
        conn.commit()
    except (SatError, FielError) as e:
        conn.rollback()
        forget_client(per["rfc_id"])
        _set_periodo(conn, periodo_id, "error", str(e))
        return
    refresh_periodo(conn, periodo_id)


# ---------------------------------------------------------------- verificación y descarga

def _verificar(conn, sol):
    per = conn.execute("SELECT * FROM periodos WHERE id=?", (sol["periodo_id"],)).fetchone()
    rfc_row = conn.execute("SELECT * FROM rfcs WHERE id=?", (per["rfc_id"],)).fetchone()
    try:
        client = get_client(conn, per["rfc_id"])
        v = client.verificar(sol["id_solicitud"])
    except (SatError, FielError) as e:
        forget_client(per["rfc_id"])
        conn.execute("UPDATE solicitudes SET mensaje=?, ultima_verificacion=? WHERE id=?",
                     ("Reintentando: %s" % e, db.now_iso(), sol["id"]))
        conn.commit()
        return
    estado = v["estado_solicitud"]
    terminal = 0
    if estado in (0, 4, 5, 6):
        terminal = 1
    elif estado == 3 and (v["codigo_estado"] == "5004" or not v["paquetes"]):
        terminal = 1
    conn.execute("UPDATE solicitudes SET estado=?, cod_estatus=?, mensaje=?, num_cfdis=?, paquetes=?, "
                 "terminal=?, ultima_verificacion=? WHERE id=?",
                 (estado, v["codigo_estado"] or v["cod_estatus"], v["mensaje"], v["numero_cfdis"],
                  json.dumps(v["paquetes"]), terminal, db.now_iso(), sol["id"]))
    conn.commit()

    if estado == 3 and v["paquetes"]:
        hechos = set(json.loads(sol["paquetes_hechos"] or "[]"))
        try:
            for pid in v["paquetes"]:
                if pid in hechos:
                    continue
                data = client.descargar(pid)
                st = ingest_zip(conn, rfc_row, data, "sat", per["direccion"])
                if st["errores"]:
                    log.warning("Paquete %s con errores: %s", pid, st["errores"][:5])
                hechos.add(pid)
                conn.execute("UPDATE solicitudes SET paquetes_hechos=? WHERE id=?",
                             (json.dumps(sorted(hechos)), sol["id"]))
                conn.commit()
            conn.execute("UPDATE solicitudes SET terminal=1 WHERE id=?", (sol["id"],))
            conn.commit()
        except SatError as e:
            intentos = sol["intentos"] + 1
            fin = 1 if intentos >= MAX_INTENTOS_DESCARGA else 0
            conn.execute("UPDATE solicitudes SET intentos=?, terminal=?, estado=?, mensaje=? WHERE id=?",
                         (intentos, fin, 4 if fin else 3, "Descarga: %s" % e, sol["id"]))
            conn.commit()
    refresh_periodo(conn, per["id"])


def poll_pending(conn, force=False):
    corte = (datetime.now() - timedelta(seconds=POLL_EVERY)).strftime("%Y-%m-%d %H:%M:%S")
    sols = conn.execute("SELECT * FROM solicitudes WHERE terminal=0 AND archivada=0 AND id_solicitud <> '' "
                        "ORDER BY id").fetchall()
    for s in sols:
        if force or not s["ultima_verificacion"] or s["ultima_verificacion"] <= corte:
            _verificar(conn, s)


# ---------------------------------------------------------------- hilo de trabajo

def _run_job(job):
    conn = db.connect()
    try:
        with _LOCK:
            kind = job[0]
            if kind == "solicitar":
                job_solicitar(conn, job[1])
            elif kind == "poll":
                poll_pending(conn, force=job[1])
    except Exception:
        log.exception("Error en tarea %s", job)
    finally:
        conn.close()


def worker():
    last_poll = 0.0
    while True:
        try:
            job = JOBS.get(timeout=10)
        except queue.Empty:
            job = None
        if job:
            _run_job(job)
        if time.time() - last_poll >= POLL_EVERY:
            _run_job(("poll", False))
            last_poll = time.time()


def start_worker():
    # Retoma periodos que quedaron "en_cola" si la app se cerró antes de solicitarlos.
    conn = db.connect()
    for p in conn.execute("SELECT id FROM periodos WHERE estado='en_cola'").fetchall():
        JOBS.put(("solicitar", p["id"]))
    conn.close()
    t = threading.Thread(target=worker, name="cfdi-worker", daemon=True)
    t.start()
    return t
