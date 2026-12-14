"""Servidor SAT simulado para pruebas locales.

Valida de verdad las firmas XMLDSig (digest + RSA-SHA1) de cada petición, así que sirve para
comprobar que el cliente arma y firma bien los mensajes. NO sustituye una prueba contra el SAT real.
"""
import base64
import hashlib
import io
import itertools
import threading
import zipfile
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from flask import Flask, Response, request
from lxml import etree
from werkzeug.serving import make_server

NS = {"s": "http://schemas.xmlsoap.org/soap/envelope/",
      "des": "http://DescargaMasivaTerceros.sat.gob.mx",
      "ds": "http://www.w3.org/2000/09/xmldsig#",
      "u": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"}


def c14n(el):
    return etree.tostring(el, method="c14n", exclusive=True, with_comments=False)


def verify_signature(sig, signed_bytes_fn):
    """Comprueba digest y firma RSA de un <Signature>. signed_bytes_fn() -> bytes que debieron hashearse."""
    si = sig.find("ds:SignedInfo", NS)
    si_bytes = c14n(si)
    expected_digest = si.findtext("ds:Reference/ds:DigestValue", namespaces=NS)
    cert_b64 = sig.findtext(".//ds:X509Certificate", namespaces=NS)
    sigval = base64.b64decode(sig.findtext("ds:SignatureValue", namespaces=NS))
    return si_bytes, expected_digest, cert_b64, sigval


def check(sig, digest_input, cert_b64=None):
    si_bytes, expected_digest, cert_b64_in_sig, sigval = verify_signature(sig, None)
    got = base64.b64encode(hashlib.sha1(digest_input).digest()).decode()
    assert got == expected_digest, "digest no coincide"
    cert = x509.load_der_x509_certificate(base64.b64decode(cert_b64 or cert_b64_in_sig))
    cert.public_key().verify(sigval, si_bytes, padding.PKCS1v15(), hashes.SHA1())  # lanza si es inválida


def soap(body_xml, header_xml=""):
    return Response('<s:Envelope xmlns:s="%s"><s:Header>%s</s:Header><s:Body>%s</s:Body></s:Envelope>'
                    % (NS["s"], header_xml, body_xml), mimetype="text/xml")


def fault(msg):
    return Response('<s:Envelope xmlns:s="%s"><s:Body><s:Fault><faultcode>s:Client</faultcode>'
                    '<faultstring>%s</faultstring></s:Fault></s:Body></s:Envelope>' % (NS["s"], msg),
                    status=500, mimetype="text/xml")


def make_cfdi(uuid, emisor, receptor, fecha, total="116.00"):
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<cfdi:Comprobante xmlns:cfdi="http://www.sat.gob.mx/cfd/4" Version="4.0" Serie="A" Folio="1" '
            'Fecha="%s" FormaPago="03" MetodoPago="PUE" SubTotal="100.00" Moneda="MXN" Total="%s" '
            'TipoDeComprobante="I" LugarExpedicion="72000">'
            '<cfdi:Emisor Rfc="%s" Nombre="EMISOR SA DE CV" RegimenFiscal="601"/>'
            '<cfdi:Receptor Rfc="%s" Nombre="RECEPTOR SA DE CV" UsoCFDI="G03" RegimenFiscalReceptor="601"/>'
            '<cfdi:Conceptos><cfdi:Concepto ClaveProdServ="01010101" Cantidad="1" ClaveUnidad="H87" '
            'Descripcion="Servicio" ValorUnitario="100.00" Importe="100.00" ObjetoImp="02"/></cfdi:Conceptos>'
            '<cfdi:Impuestos TotalImpuestosTrasladados="16.00"><cfdi:Traslados><cfdi:Traslado Base="100.00" '
            'Impuesto="002" TipoFactor="Tasa" TasaOCuota="0.160000" Importe="16.00"/></cfdi:Traslados></cfdi:Impuestos>'
            '<cfdi:Complemento><tfd:TimbreFiscalDigital xmlns:tfd="http://www.sat.gob.mx/TimbreFiscalDigital" '
            'Version="1.1" UUID="%s" FechaTimbrado="%s"/></cfdi:Complemento></cfdi:Comprobante>'
            % (fecha, total, emisor, receptor, uuid, fecha)).encode("utf-8")


class MockSat:
    def __init__(self, mi_rfc):
        self.mi_rfc = mi_rfc
        self.app = Flask("mock_sat")
        self.ids = itertools.count(1)
        self.solicitudes = {}   # id -> dict(llamadas, paquete)
        self.paquetes = {}
        self.log = []
        self._routes()
        self.server = make_server("127.0.0.1", 0, self.app, threaded=True)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def urls(self):
        base = "http://127.0.0.1:%d" % self.port
        return {"auth": base + "/Autenticacion/Autenticacion.svc", "solicita": base + "/SolicitaDescargaService.svc",
                "verifica": base + "/VerificaSolicitudDescargaService.svc",
                "descarga": base + "/DescargaMasivaService.svc"}

    def stop(self):
        self.server.shutdown()

    def _routes(self):
        app = self.app

        @app.post("/Autenticacion/Autenticacion.svc")
        def auth():
            try:
                root = etree.fromstring(request.data)
                ts = root.find(".//u:Timestamp", NS)
                sig = root.find(".//ds:Signature", NS)
                bst = root.find(".//{http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd}"
                                "BinarySecurityToken").text
                check(sig, c14n(ts), cert_b64=bst)
            except Exception as e:
                return fault("Auth inválida: %r" % e)
            self.log.append("auth")
            return soap('<AutenticaResponse xmlns="http://DescargaMasivaTerceros.gob.mx"><AutenticaResult>TOKEN-OK'
                        '</AutenticaResult></AutenticaResponse>')

        def signed_op():
            if request.headers.get("Authorization") != 'WRAP access_token="TOKEN-OK"':
                raise AssertionError("Authorization inválido")
            root = etree.fromstring(request.data)
            op = root.find("s:Body", NS)[0]
            inner = op[0]
            sig = inner.find("ds:Signature", NS)
            si_bytes, expected, cert_b64, sigval = verify_signature(sig, None)
            inner.remove(sig)                      # firma enveloped: se quita antes de calcular el digest
            check_digest = base64.b64encode(hashlib.sha1(c14n(op)).digest()).decode()
            assert check_digest == expected, "digest enveloped no coincide"
            cert = x509.load_der_x509_certificate(base64.b64decode(cert_b64))
            cert.public_key().verify(sigval, si_bytes, padding.PKCS1v15(), hashes.SHA1())
            return op, inner

        @app.post("/SolicitaDescargaService.svc")
        def solicita():
            try:
                op, inner = signed_op()
            except Exception as e:
                return fault("Firma inválida: %r" % e)
            name = etree.QName(op).localname
            ini = datetime.fromisoformat(inner.get("FechaInicial"))
            fin = datetime.fromisoformat(inner.get("FechaFinal"))
            assert inner.get("RfcSolicitante") == self.mi_rfc
            if (fin - ini).days > 20:     # fuerza la división del rango (código 5003)
                return soap('<%sResponse xmlns="%s"><%sResult CodEstatus="5003" Mensaje="Tope máximo"/></%sResponse>'
                            % (name, NS["des"], name, name))
            sid = "SOL-%d" % next(self.ids)
            emisor = self.mi_rfc if name.endswith("Emitidos") else "BBB010101BBB"
            receptor = self.mi_rfc if name.endswith("Recibidos") else "CCC010101CCC"
            xmls = [make_cfdi("%08d-0000-4000-8000-%012d" % (i, int(sid[4:])), emisor, receptor,
                              (ini).strftime("%Y-%m-%dT10:%M:%S").replace("%M", "00"))
                    for i in (1, 2)]
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for i, x in enumerate(xmls):
                    z.writestr("%s_%d.xml" % (sid, i), x)
            self.solicitudes[sid] = {"llamadas": 0, "paquete": "PKG-" + sid}
            self.paquetes["PKG-" + sid] = buf.getvalue()
            self.log.append("solicita " + name)
            return soap('<%sResponse xmlns="%s"><%sResult IdSolicitud="%s" CodEstatus="5000" Mensaje="Solicitud Aceptada"/>'
                        '</%sResponse>' % (name, NS["des"], name, sid, name))

        @app.post("/VerificaSolicitudDescargaService.svc")
        def verifica():
            try:
                op, inner = signed_op()
            except Exception as e:
                return fault("Firma inválida: %r" % e)
            s = self.solicitudes[inner.get("IdSolicitud")]
            s["llamadas"] += 1
            estado, pk = (2, "") if s["llamadas"] < 2 else (3, "<IdsPaquetes>%s</IdsPaquetes>" % s["paquete"])
            self.log.append("verifica")
            return soap('<VerificaSolicitudDescargaResponse xmlns="%s"><VerificaSolicitudDescargaResult CodEstatus="5000" '
                        'EstadoSolicitud="%d" CodigoEstadoSolicitud="5000" NumeroCFDIs="2" Mensaje="Solicitud Aceptada">%s'
                        '</VerificaSolicitudDescargaResult></VerificaSolicitudDescargaResponse>' % (NS["des"], estado, pk))

        @app.post("/DescargaMasivaService.svc")
        def descarga():
            try:
                op, inner = signed_op()
            except Exception as e:
                return fault("Firma inválida: %r" % e)
            data = base64.b64encode(self.paquetes[inner.get("IdPaquete")]).decode()
            self.log.append("descarga")
            return soap('<RespuestaDescargaMasivaTercerosSalida xmlns="%s"><Paquete>%s</Paquete>'
                        '</RespuestaDescargaMasivaTercerosSalida>' % (NS["des"], data),
                        '<h:respuesta xmlns:h="%s" CodEstatus="5000" Mensaje="Solicitud Aceptada"/>' % NS["des"])
