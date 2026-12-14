"""Prueba de punta a punta contra un SAT simulado (firmas verificadas de verdad).

Ejecutar:  python -m unittest discover -s tests -v
"""
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

TMP = tempfile.mkdtemp(prefix="cfdi_test_")
os.environ["CFDI_DATA_DIR"] = TMP
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID, ObjectIdentifier  # noqa: E402

import db  # noqa: E402
import sat_client  # noqa: E402
import sync  # noqa: E402
from app import app  # noqa: E402
from cfdi_parser import CfdiError, parse_cfdi  # noqa: E402
from mock_sat import MockSat, make_cfdi  # noqa: E402

RFC = "AAA010101AAA"
PWD = "clave-de-prueba"


def make_fiel_files(rfc=RFC, pwd=PWD):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "EMPRESA DE PRUEBA"),
                      x509.NameAttribute(ObjectIdentifier("2.5.4.45"), rfc + " / HEGJ820506MDFRNN08")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365)).sign(key, hashes.SHA256()))
    cer = cert.public_bytes(serialization.Encoding.DER)
    k = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                          serialization.BestAvailableEncryption(pwd.encode()))
    return cer, k


class E2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        cls.mock = MockSat(RFC)
        sat_client.URLS.update(cls.mock.urls())
        sync.POLL_EVERY = 0
        app.config["TESTING"] = True
        cls.client = app.test_client()
        cls.cer, cls.key = make_fiel_files()

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def token(self):
        html = self.client.get("/rfcs").get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    # --- las pruebas dependen del orden: 1 alta de RFC, 2 sincronización, 3 filtros/exportación, 4 importación
    def test_1_alta_rfc(self):
        r = self.client.post("/rfcs", data={"csrf_token": self.token(), "password": "mala",
                                            "cer": (io.BytesIO(self.cer), "a.cer"), "key": (io.BytesIO(self.key), "a.key")},
                             content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("contraseña incorrecta", r.get_data(as_text=True))
        r = self.client.post("/rfcs", data={"csrf_token": self.token(), "password": PWD,
                                            "cer": (io.BytesIO(self.cer), "a.cer"), "key": (io.BytesIO(self.key), "a.key")},
                             content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("RFC %s guardado" % RFC, r.get_data(as_text=True))
        # sin token CSRF debe rechazarse
        self.assertEqual(self.client.post("/rfcs/1/activo").status_code, 400)

    def test_2_sincronizacion(self):
        ref = datetime.now(sync.MX) - timedelta(days=40)
        anio, mes = ref.year, ref.month
        conn = db.connect()
        n = sync.programar(conn, [1], ["emitidos", "recibidos"], anio, [mes])
        self.assertEqual(n, 2)
        while not sync.JOBS.empty():
            sync._run_job(sync.JOBS.get())
        sols = conn.execute("SELECT * FROM solicitudes").fetchall()
        self.assertEqual(len(sols), 4, "el rango debió dividirse en 2 por dirección (código 5003)")
        sync._run_job(("poll", True))   # 1.ª verificación: en proceso
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM cfdis").fetchone()[0], 0)
        sync._run_job(("poll", True))   # 2.ª: terminada + descarga
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM cfdis").fetchone()[0], 8)
        estados = {r["estado"] for r in conn.execute("SELECT estado FROM periodos")}
        self.assertEqual(estados, {"descargado"})
        # repetir no duplica ni vuelve a solicitar
        self.assertEqual(sync.programar(conn, [1], ["emitidos"], anio, [mes]), 0)
        conn.close()
        self.assertEqual(self.mock.log.count("descarga"), 4)

    def test_3_filtros_y_exportacion(self):
        c = self.client
        self.assertEqual(c.get("/").status_code, 200)
        self.assertEqual(c.get("/solicitudes").status_code, 200)
        html = c.get("/cfdis").get_data(as_text=True)
        self.assertIn("8</b> CFDIs", html)
        self.assertIn("3</b> CFDIs" if False else "4</b> CFDIs", c.get("/cfdis?direccion=emitidos").get_data(as_text=True))
        self.assertIn("0</b> CFDIs", c.get("/cfdis?emisor=NOEXISTE").get_data(as_text=True))
        self.assertIn("8</b> CFDIs", c.get("/cfdis?min_total=100&max_total=200&tipo=I").get_data(as_text=True))
        self.assertIn("0</b> CFDIs", c.get("/cfdis?min_total=500").get_data(as_text=True))
        # inyección SQL / comodines no rompen nada
        self.assertEqual(c.get("/cfdis?emisor=%27%3B%20DROP%20TABLE%20cfdis%3B--&q=%25").status_code, 200)
        self.assertIn("8</b> CFDIs", c.get("/cfdis").get_data(as_text=True))
        # exportaciones
        z = zipfile.ZipFile(io.BytesIO(c.get("/cfdis/exportar/zip?direccion=recibidos").data))
        names = z.namelist()
        self.assertEqual(len(names), 4)
        self.assertTrue(all(n.startswith(RFC + "/recibidos/") and n.endswith(".xml") for n in names))
        parse_cfdi(z.read(names[0]))
        from lxml import etree
        resumen = etree.fromstring(c.get("/cfdis/exportar/xml").data)
        self.assertEqual(resumen.get("total"), "8")
        self.assertEqual(len(resumen), 8)
        self.assertEqual(resumen[0].get("rfc_propio"), RFC)
        csv_data = c.get("/cfdis/exportar/csv").data.decode("utf-8-sig").strip().splitlines()
        self.assertEqual(len(csv_data), 9)
        # XML individual (se muestra como texto plano)
        conn = db.connect()
        u = conn.execute("SELECT rfc_id, direccion, uuid FROM cfdis LIMIT 1").fetchone()
        conn.close()
        r = c.get("/cfdis/xml/%d/%s/%s" % (u["rfc_id"], u["direccion"], u["uuid"]))
        self.assertEqual(r.mimetype, "text/plain")
        self.assertIn("TimbreFiscalDigital", r.get_data(as_text=True))

    def test_4_importacion_y_parser(self):
        c = self.client
        x_ok = make_cfdi("ABCDEF01-0000-4000-8000-000000000001", RFC, "CCC010101CCC", "2026-03-05T12:00:00")
        x_ajeno = make_cfdi("ABCDEF01-0000-4000-8000-000000000002", "ZZZ010101ZZZ", "YYY010101YYY", "2026-03-05T12:00:00")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.xml", x_ok)
            z.writestr("b.xml", x_ajeno)
            z.writestr("c.xml", b"<no-es-cfdi/>")
            z.writestr("leeme.txt", b"hola")
        data = {"csrf_token": self.token(), "rfc_id": "1", "archivos": (io.BytesIO(buf.getvalue()), "p.zip")}
        r = c.post("/importar", data=data, content_type="multipart/form-data", follow_redirects=True).get_data(as_text=True)
        self.assertIn("1 nuevos, 0 ya existían, 1 omitidos, 2 con error", r)
        data = {"csrf_token": self.token(), "rfc_id": "1", "archivos": (io.BytesIO(x_ok), "a.xml")}
        r = c.post("/importar", data=data, content_type="multipart/form-data", follow_redirects=True).get_data(as_text=True)
        self.assertIn("0 nuevos, 1 ya existían", r)
        d = parse_cfdi(x_ok)
        self.assertEqual((d["subtotal"], d["iva_trasladado"], d["total"], d["anio"], d["mes"]), (100.0, 16.0, 116.0, 2026, 3))
        # XXE: una entidad externa no debe resolverse
        xxe = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
               b'<cfdi:Comprobante xmlns:cfdi="http://www.sat.gob.mx/cfd/4" Fecha="2026-01-01T00:00:00" Total="1">&e;</cfdi:Comprobante>')
        with self.assertRaises(CfdiError):
            parse_cfdi(xxe)

    def test_5_eliminar_rfc_borra_todo(self):
        r = self.client.post("/rfcs/1/eliminar", data={"csrf_token": self.token()}, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        conn = db.connect()
        for t in ("rfcs", "periodos", "solicitudes", "cfdis"):
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0], 0, t)
        conn.close()


if __name__ == "__main__":
    unittest.main()
