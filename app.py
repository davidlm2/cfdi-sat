"""App local para descargar, almacenar y consultar CFDIs del SAT de varios RFC.

Uso:  python app.py   ->  http://127.0.0.1:8765
"""
import logging
import os
import re
import secrets
import threading
import webbrowser
from datetime import datetime, timezone

from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, session, url_for

import db
import exporter
import sync
from cfdi_parser import CfdiError
from fiel import Fiel, FielError

MESES = ["Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"]
DIRECCIONES = ("emitidos", "recibidos")
TIPOS = {"I": "Ingreso", "E": "Egreso", "T": "Traslado", "N": "Nómina", "P": "Pago"}
ESTADOS = {"pendiente": "Pendiente", "en_cola": "En cola", "solicitado": "En el SAT…",
           "descargado": "Descargado", "sin_cfdis": "Sin CFDIs", "error": "Error", "importado": "Importado"}
RFC_RE = re.compile(r"^[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}$")
UUID_RE = re.compile(r"^[0-9A-F-]{36}$")

app = Flask(__name__)
app.secret_key = db.flask_secret()
app.config.update(MAX_CONTENT_LENGTH=500 * 1024 * 1024, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_HTTPONLY=True)


# ---------------------------------------------------------------- seguridad básica (app local)

@app.before_request
def _guard():
    host = request.host.rsplit(":", 1)[0].strip("[]")
    if host not in ("127.0.0.1", "localhost", "::1"):
        abort(400)  # evita DNS rebinding
    if request.method == "POST":
        tok = session.get("csrf")
        if not tok or not secrets.compare_digest(tok, request.form.get("csrf_token", "")):
            abort(400, "Token de seguridad inválido; recarga la página e inténtalo de nuevo.")


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.template_filter("money")
def money(v):
    return "{:,.2f}".format(v or 0)


app.jinja_env.globals.update(csrf_token=csrf_token, MESES=MESES, TIPOS=TIPOS, ESTADOS=ESTADOS)


@app.errorhandler(400)
@app.errorhandler(413)
def _err(e):
    return render_template("error.html", mensaje=getattr(e, "description", str(e))), e.code


# ---------------------------------------------------------------- inicio: registro mensual

@app.get("/")
def index():
    hoy = datetime.now()
    anio = request.args.get("anio", type=int) or hoy.year
    conn = db.connect()
    rfcs = conn.execute("SELECT id, rfc, nombre, (length(cer) > 0 AND length(key) > 0 AND length(pwd_enc) > 0) AS tiene_fiel FROM rfcs WHERE activo=1 ORDER BY rfc").fetchall()
    periodos = {(p["rfc_id"], p["direccion"], p["mes"]): p for p in conn.execute(
        "SELECT * FROM periodos WHERE anio=?", (anio,))}
    conteos = {(c["rfc_id"], c["direccion"], c["mes"]): c for c in conn.execute(
        "SELECT rfc_id, direccion, mes, COUNT(*) n, SUM(total_mxn) total FROM cfdis WHERE anio=? "
        "GROUP BY rfc_id, direccion, mes", (anio,))}
    filas = []
    for r in rfcs:
        for d in DIRECCIONES:
            celdas = []
            for mes in range(1, 13):
                p, c = periodos.get((r["id"], d, mes)), conteos.get((r["id"], d, mes))
                n = c["n"] if c else 0
                estado = p["estado"] if p else ("importado" if n else "pendiente")
                if estado == "pendiente" and n:
                    estado = "importado"
                celdas.append({"mes": mes, "estado": estado, "n": n, "total": c["total"] if c else 0,
                               "mensaje": p["mensaje"] if p else ""})
            filas.append({"rfc": r, "direccion": d, "celdas": celdas})
    activas = conn.execute("SELECT COUNT(*) FROM periodos WHERE estado IN ('en_cola','solicitado')").fetchone()[0]
    conn.close()
    return render_template("index.html", anio=anio, anios=range(hoy.year, hoy.year - 6, -1), rfcs=rfcs,
                           filas=filas, activas=activas, mes_actual=hoy.month if anio == hoy.year else 12)


@app.post("/sync")
def sync_post():
    hoy = datetime.now()
    anio = request.form.get("anio", type=int) or hoy.year
    if not (hoy.year - 5 <= anio <= hoy.year):
        flash("El SAT solo permite consultar los últimos 5 años más el actual.", "error")
        return redirect(url_for("index"))
    rfc_ids = [int(x) for x in request.form.getlist("rfc_id") if x.isdigit()]
    dirs = [d for d in request.form.getlist("direccion") if d in DIRECCIONES]
    m1 = request.form.get("mes_desde", 1, type=int)
    m2 = request.form.get("mes_hasta", 12, type=int)
    meses = range(max(1, min(m1, m2)), min(12, max(m1, m2)) + 1)
    if not rfc_ids or not dirs:
        flash("Elige al menos un RFC y emitidos y/o recibidos.", "error")
        return redirect(url_for("index", anio=anio))
    conn = db.connect()
    con_fiel = {r["id"] for r in conn.execute("SELECT id FROM rfcs WHERE length(cer) > 0 AND length(key) > 0 "
                                              "AND length(pwd_enc) > 0")}
    omitidos = [i for i in rfc_ids if i not in con_fiel]
    rfc_ids = [i for i in rfc_ids if i in con_fiel]
    if omitidos:
        flash("Se omitieron RFC sin e.firma: la descarga del SAT la necesita (la CIEC sola no basta).", "info")
    n = sync.programar(conn, rfc_ids, dirs, anio, meses, forzar=bool(request.form.get("forzar"))) if rfc_ids else 0
    conn.close()
    if n:
        flash("Se encolaron %d periodos. El SAT puede tardar de minutos a varias horas; "
              "la app seguirá verificando mientras esté abierta." % n, "ok")
    else:
        flash("No había periodos nuevos por solicitar (los ya descargados se omiten salvo que marques "
              "«volver a solicitar»).", "info")
    return redirect(url_for("index", anio=anio))


# ---------------------------------------------------------------- RFC y e.firma

@app.route("/rfcs", methods=["GET", "POST"])
def rfcs():
    conn = db.connect()
    if request.method == "POST":
        _guardar_rfc(conn)
        conn.close()
        return redirect(url_for("rfcs"))
    lista = conn.execute(
        "SELECT r.id, r.rfc, r.nombre, r.vigencia_hasta, r.activo, "
        "(length(r.cer) > 0 AND length(r.key) > 0 AND length(r.pwd_enc) > 0) AS tiene_fiel, "
        "(r.ciec_enc IS NOT NULL AND length(r.ciec_enc) > 0) AS tiene_ciec, "
        "(SELECT COUNT(*) FROM cfdis c WHERE c.rfc_id=r.id) AS n_cfdis FROM rfcs r ORDER BY r.rfc").fetchall()
    conn.close()
    return render_template("rfcs.html", lista=lista, hoy=str(datetime.now().date()))


def _guardar_rfc(conn):
    """Alta o actualización de un RFC con e.firma y/o clave CIEC (al menos una)."""
    cer, key = request.files.get("cer"), request.files.get("key")
    pwd = request.form.get("password", "")
    ciec = request.form.get("ciec", "").strip()
    nombre = request.form.get("nombre", "").strip()
    rfc_manual = request.form.get("rfc", "").strip().upper()
    hay_cer = bool(cer and cer.filename)
    hay_key = bool(key and key.filename)
    hay_fiel = hay_cer or hay_key or bool(pwd)

    if not hay_fiel and not ciec:
        flash("Captura la clave CIEC, la e.firma (.cer, .key y contraseña), o ambas.", "error")
        return
    if hay_fiel and not (hay_cer and hay_key and pwd):
        flash("Para guardar la e.firma sube el .cer, el .key y escribe su contraseña.", "error")
        return

    rfc, vigencia, cer_bytes, key_bytes, pwd_enc, fiel_nombre = "", None, None, None, None, ""
    if hay_fiel:
        cer_bytes, key_bytes = cer.read(), key.read()
        try:
            fiel = Fiel(cer_bytes, key_bytes, pwd)
            rfc = (fiel.rfc or rfc_manual).strip().upper()
            if not RFC_RE.match(rfc):
                raise FielError("No se pudo leer el RFC del certificado; escríbelo en el campo RFC.")
            if fiel.vigencia_hasta < datetime.now(timezone.utc):
                raise FielError("Esa e.firma está vencida (%s)." % fiel.vigencia_hasta.date())
        except FielError as e:
            flash(str(e), "error")
            return
        vigencia, pwd_enc, fiel_nombre = str(fiel.vigencia_hasta.date()), db.encrypt_pwd(pwd), fiel.nombre
    else:
        rfc = rfc_manual
        if not RFC_RE.match(rfc):
            flash("Escribe el RFC (12 o 13 caracteres) para guardar solo la clave CIEC.", "error")
            return

    ciec_enc = db.encrypt_pwd(ciec) if ciec else None
    existente = conn.execute("SELECT id FROM rfcs WHERE rfc=?", (rfc,)).fetchone()
    if existente is None:
        conn.execute(
            "INSERT INTO rfcs (rfc, nombre, cer, key, pwd_enc, ciec_enc, vigencia_hasta, creado) VALUES (?,?,?,?,?,?,?,?)",
            (rfc, nombre or fiel_nombre, cer_bytes or b"", key_bytes or b"", pwd_enc or b"", ciec_enc, vigencia,
             db.now_iso()))
        rfc_id = conn.execute("SELECT id FROM rfcs WHERE rfc=?", (rfc,)).fetchone()["id"]
    else:
        rfc_id = existente["id"]
        if hay_fiel:
            conn.execute("UPDATE rfcs SET cer=?, key=?, pwd_enc=?, vigencia_hasta=? WHERE id=?",
                         (cer_bytes, key_bytes, pwd_enc, vigencia, rfc_id))
        if ciec_enc:
            conn.execute("UPDATE rfcs SET ciec_enc=? WHERE id=?", (ciec_enc, rfc_id))
        if nombre or fiel_nombre:
            conn.execute("UPDATE rfcs SET nombre=? WHERE id=?", (nombre or fiel_nombre, rfc_id))
        conn.execute("UPDATE rfcs SET activo=1 WHERE id=?", (rfc_id,))
    conn.commit()
    sync.forget_client(rfc_id)
    partes = (["e.firma"] if hay_fiel else []) + (["clave CIEC"] if ciec else [])
    flash("RFC %s guardado (%s)." % (rfc, " y ".join(partes)), "ok")


@app.post("/rfcs/<int:rfc_id>/claves")
def rfc_claves(rfc_id):
    """Devuelve las claves guardadas de un RFC (solo desde esta computadora, con token CSRF)."""
    conn = db.connect()
    r = conn.execute("SELECT rfc, pwd_enc, ciec_enc FROM rfcs WHERE id=?", (rfc_id,)).fetchone()
    conn.close()
    if r is None:
        abort(404)

    def abre(v):
        try:
            return db.decrypt_pwd(bytes(v)) if v else ""
        except Exception:
            return ""

    resp = jsonify({"rfc": r["rfc"], "ciec": abre(r["ciec_enc"]), "fiel": abre(r["pwd_enc"])})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/rfcs/<int:rfc_id>/ciec/borrar")
def rfc_ciec_borrar(rfc_id):
    conn = db.connect()
    conn.execute("UPDATE rfcs SET ciec_enc=NULL WHERE id=?", (rfc_id,))
    conn.commit()
    conn.close()
    flash("Clave CIEC eliminada.", "ok")
    return redirect(url_for("rfcs"))


@app.post("/rfcs/<int:rfc_id>/activo")
def rfc_activo(rfc_id):
    conn = db.connect()
    conn.execute("UPDATE rfcs SET activo = 1 - activo WHERE id=?", (rfc_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("rfcs"))


@app.post("/rfcs/<int:rfc_id>/eliminar")
def rfc_eliminar(rfc_id):
    conn = db.connect()
    conn.execute("DELETE FROM rfcs WHERE id=?", (rfc_id,))
    conn.commit()
    conn.close()
    sync.forget_client(rfc_id)
    flash("RFC eliminado junto con su e.firma, registro mensual y CFDIs.", "ok")
    return redirect(url_for("rfcs"))


# ---------------------------------------------------------------- solicitudes al SAT

@app.get("/solicitudes")
def solicitudes():
    conn = db.connect()
    filas = conn.execute(
        "SELECT s.*, p.anio, p.mes, p.direccion, r.rfc FROM solicitudes s JOIN periodos p ON p.id=s.periodo_id "
        "JOIN rfcs r ON r.id=p.rfc_id ORDER BY s.id DESC LIMIT 300").fetchall()
    activas = sum(1 for f in filas if not f["terminal"])
    conn.close()
    return render_template("solicitudes.html", filas=filas, activas=activas)


@app.post("/solicitudes/verificar")
def solicitudes_verificar():
    sync.JOBS.put(("poll", True))
    flash("Verificando solicitudes pendientes en el SAT… actualiza en unos segundos.", "info")
    return redirect(url_for("solicitudes"))


# ---------------------------------------------------------------- consulta, filtros y exportación

@app.get("/cfdis")
def cfdis():
    conn = db.connect()
    where, params = db.build_where(request.args)
    base = " FROM cfdis c JOIN rfcs r ON r.id = c.rfc_id" + where
    resumen = conn.execute(
        "SELECT c.tipo_comprobante AS tipo, COUNT(*) n, SUM(c.subtotal) subtotal, SUM(c.iva_trasladado) iva, "
        "SUM(c.iva_retenido + c.isr_retenido) retenciones, SUM(c.total_mxn) total" + base +
        " GROUP BY c.tipo_comprobante ORDER BY 1", params).fetchall()
    total_n = sum(r["n"] for r in resumen)
    page = max(1, request.args.get("p", 1, type=int))
    per = 100
    filas = conn.execute("SELECT " + db.LIST_COLS + base + db.order_by(request.args) + " LIMIT ? OFFSET ?",
                         params + [per, (page - 1) * per]).fetchall()
    lista_rfcs = conn.execute("SELECT id, rfc FROM rfcs ORDER BY rfc").fetchall()
    monedas = [r[0] for r in conn.execute("SELECT DISTINCT moneda FROM cfdis ORDER BY 1") if r[0]]
    conn.close()
    qs = {k: v for k, v in request.args.items() if k != "p" and v}
    return render_template("cfdis.html", filas=filas, resumen=resumen, total_n=total_n, page=page,
                           paginas=max(1, -(-total_n // per)), qs=qs, lista_rfcs=lista_rfcs, monedas=monedas,
                           a=request.args)


@app.get("/cfdis/exportar/<fmt>")
def cfdis_exportar(fmt):
    where, params = db.build_where(request.args)
    conn = db.connect()
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    try:
        if fmt == "zip":
            data, mime, name = exporter.export_zip(conn, where, params), "application/zip", "cfdis_%s.zip" % stamp
        elif fmt == "xml":
            data, mime, name = (exporter.export_resumen_xml(conn, where, params), "application/xml",
                                "cfdis_resumen_%s.xml" % stamp)
        elif fmt == "csv":
            data, mime, name = exporter.export_csv(conn, where, params), "text/csv", "cfdis_%s.csv" % stamp
        else:
            abort(404)
    finally:
        conn.close()
    return Response(data, mimetype=mime, headers={"Content-Disposition": 'attachment; filename="%s"' % name})


@app.get("/cfdis/xml/<int:rfc_id>/<direccion>/<uuid>")
def cfdi_xml(rfc_id, direccion, uuid):
    uuid = uuid.upper()
    if direccion not in DIRECCIONES or not UUID_RE.match(uuid):
        abort(404)
    conn = db.connect()
    r = conn.execute("SELECT xml FROM cfdis WHERE rfc_id=? AND direccion=? AND uuid=?",
                     (rfc_id, direccion, uuid)).fetchone()
    conn.close()
    if r is None:
        abort(404)
    if request.args.get("descargar"):
        return Response(bytes(r["xml"]), mimetype="application/xml",
                        headers={"Content-Disposition": 'attachment; filename="%s.xml"' % uuid})
    # Se muestra como texto plano (nunca se interpreta el XML en el navegador).
    return Response(bytes(r["xml"]), mimetype="text/plain", headers={"X-Content-Type-Options": "nosniff"})


# ---------------------------------------------------------------- importación manual

@app.route("/importar", methods=["GET", "POST"])
def importar():
    conn = db.connect()
    lista = conn.execute("SELECT id, rfc FROM rfcs ORDER BY rfc").fetchall()
    if request.method == "POST":
        rfc_row = conn.execute("SELECT * FROM rfcs WHERE id=?", (request.form.get("rfc_id", type=int),)).fetchone()
        archivos = [f for f in request.files.getlist("archivos") if f and f.filename]
        if rfc_row is None or not archivos:
            flash("Elige el RFC y al menos un archivo .xml o .zip.", "error")
            conn.close()
            return redirect(url_for("importar"))
        tot = {"nuevos": 0, "duplicados": 0, "omitidos": 0, "errores": []}
        for f in archivos:
            data = f.read()
            if f.filename.lower().endswith(".zip"):
                st = sync.ingest_zip(conn, rfc_row, data, "importado")
            else:
                st = {"nuevos": 0, "duplicados": 0, "omitidos": 0, "errores": []}
                try:
                    res = sync.ingest_xml(conn, rfc_row, data, "importado")
                    st["nuevos" if res == "nuevo" else "duplicados"] += 1
                except CfdiError as e:
                    st["errores"].append("%s: %s" % (f.filename, e))
                conn.commit()
            for k in ("nuevos", "duplicados", "omitidos"):
                tot[k] += st[k]
            tot["errores"] += st["errores"]
        conn.close()
        flash("Importación: %d nuevos, %d ya existían, %d omitidos, %d con error."
              % (tot["nuevos"], tot["duplicados"], tot["omitidos"], len(tot["errores"])), "ok")
        for e in tot["errores"][:10]:
            flash(e, "error")
        return redirect(url_for("importar"))
    conn.close()
    return render_template("importar.html", lista=lista)


# ---------------------------------------------------------------- arranque

def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    db.init_db()
    sync.start_worker()
    port = int(os.environ.get("CFDI_PORT", "8765"))
    url = "http://127.0.0.1:%d" % port
    print("\n  CFDI SAT local listo en %s  (Ctrl+C para cerrar)\n" % url)
    if not os.environ.get("CFDI_NO_BROWSER"):
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
