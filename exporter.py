"""Exportación de CFDIs filtrados: ZIP de XML originales, XML resumen y CSV."""
import csv
import io
import zipfile
from datetime import datetime

from lxml import etree

import db

CAMPOS = ["rfc_propio", "direccion", "uuid", "version", "serie", "folio", "fecha", "tipo_comprobante",
          "forma_pago", "metodo_pago", "moneda", "tipo_cambio", "subtotal", "descuento", "total",
          "total_mxn", "emisor_rfc", "emisor_nombre", "emisor_regimen", "receptor_rfc", "receptor_nombre",
          "receptor_regimen", "uso_cfdi", "iva_trasladado", "ieps_trasladado", "iva_retenido",
          "isr_retenido", "total_trasladados", "total_retenidos", "complementos"]


def _rows(conn, where, params, limit=None):
    sql = "SELECT %s FROM cfdis c JOIN rfcs r ON r.id = c.rfc_id%s ORDER BY c.fecha, c.uuid" % (
        db.LIST_COLS, where)
    if limit:
        sql += " LIMIT %d" % limit
    return conn.execute(sql, params)


def export_zip(conn, where, params) -> bytes:
    """ZIP con el XML original de cada CFDI: RFC/direccion/AAAA-MM/UUID.xml"""
    buf = io.BytesIO()
    sql = ("SELECT r.rfc AS rfc_propio, c.direccion, c.anio, c.mes, c.uuid, c.xml FROM cfdis c "
           "JOIN rfcs r ON r.id = c.rfc_id" + where + " ORDER BY c.fecha, c.uuid")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in conn.execute(sql, params):
            z.writestr("%s/%s/%04d-%02d/%s.xml" % (r["rfc_propio"], r["direccion"], r["anio"], r["mes"],
                                                    r["uuid"]), bytes(r["xml"]))
    return buf.getvalue()


def export_resumen_xml(conn, where, params) -> bytes:
    """Un solo XML con los datos de cada CFDI como atributos (útil para integrarlo con otros sistemas)."""
    root = etree.Element("CFDIs", generado=datetime.now().strftime("%Y-%m-%dT%H:%M:%S"))
    n = 0
    for r in _rows(conn, where, params):
        el = etree.SubElement(root, "CFDI")
        for campo in CAMPOS:
            v = r[campo]
            if v not in (None, ""):
                el.set(campo, str(v))
        n += 1
    root.set("total", str(n))
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)


def export_csv(conn, where, params) -> bytes:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(CAMPOS)
    for r in _rows(conn, where, params):
        w.writerow([r[c] if r[c] is not None else "" for c in CAMPOS])
    return out.getvalue().encode("utf-8-sig")  # BOM para que Excel respete los acentos
