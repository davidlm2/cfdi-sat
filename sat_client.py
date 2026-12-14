"""Cliente del servicio web de Descarga Masiva de CFDI del SAT (versión 1.5).

Flujo: autenticar -> solicitar -> verificar (hasta que termine) -> descargar paquetes (ZIP con XML).
Todo se firma con la e.firma del contribuyente (RSA-SHA1, XMLDSig, WS-Security).
"""
import base64
import hashlib
import uuid as uuidlib
from datetime import datetime, timedelta, timezone

import requests
from lxml import etree

from fiel import Fiel

URLS = {
    "auth": "https://cfdidescargamasivasolicitud.clouda.sat.gob.mx/Autenticacion/Autenticacion.svc",
    "solicita": "https://cfdidescargamasivasolicitud.clouda.sat.gob.mx/SolicitaDescargaService.svc",
    "verifica": "https://cfdidescargamasivasolicitud.clouda.sat.gob.mx/VerificaSolicitudDescargaService.svc",
    "descarga": "https://cfdidescargamasiva.clouda.sat.gob.mx/DescargaMasivaService.svc",
}
ACTIONS = {
    "auth": "http://DescargaMasivaTerceros.gob.mx/IAutenticacion/Autentica",
    "emitidos": "http://DescargaMasivaTerceros.sat.gob.mx/ISolicitaDescargaService/SolicitaDescargaEmitidos",
    "recibidos": "http://DescargaMasivaTerceros.sat.gob.mx/ISolicitaDescargaService/SolicitaDescargaRecibidos",
    "verifica": "http://DescargaMasivaTerceros.sat.gob.mx/IVerificaSolicitudDescargaService/VerificaSolicitudDescarga",
    "descarga": "http://DescargaMasivaTerceros.sat.gob.mx/IDescargaMasivaTercerosService/Descargar",
}

NS_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
NS_DES = "http://DescargaMasivaTerceros.sat.gob.mx"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS_WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
NS_WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
X509_VALUE_TYPE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
B64_ENCODING = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"

# Estados de la solicitud según el SAT
ESTADOS = {0: "Token inválido", 1: "Aceptada", 2: "En proceso", 3: "Terminada",
           4: "Error", 5: "Rechazada", 6: "Vencida"}


class SatError(Exception):
    def __init__(self, mensaje, codigo=None):
        super().__init__(mensaje)
        self.codigo = codigo
        self.mensaje = mensaje


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _c14n(el) -> bytes:
    return etree.tostring(el, method="c14n", exclusive=True, with_comments=False)


def _ds(tag):
    return "{%s}%s" % (NS_DS, tag)


def _des(tag):
    return "{%s}%s" % (NS_DES, tag)


def _utc_stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


# ---------------------------------------------------------------- construcción de mensajes

def build_auth_request(fiel: Fiel, now=None) -> str:
    now = now or datetime.now(timezone.utc)
    created, expires = _utc_stamp(now), _utc_stamp(now + timedelta(minutes=5))
    token_id = "uuid-%s-1" % uuidlib.uuid4()

    timestamp_c14n = ('<u:Timestamp xmlns:u="%s" u:Id="_0"><u:Created>%s</u:Created>'
                      '<u:Expires>%s</u:Expires></u:Timestamp>' % (NS_WSU, created, expires))
    digest = _b64(hashlib.sha1(timestamp_c14n.encode()).digest())

    def signed_info(with_ns):
        ns = ' xmlns="%s"' % NS_DS if with_ns else ""
        return ('<SignedInfo%s><CanonicalizationMethod Algorithm="%s"></CanonicalizationMethod>'
                '<SignatureMethod Algorithm="%s"></SignatureMethod><Reference URI="#_0"><Transforms>'
                '<Transform Algorithm="%s"></Transform></Transforms><DigestMethod Algorithm="%s">'
                '</DigestMethod><DigestValue>%s</DigestValue></Reference></SignedInfo>'
                % (ns, EXC_C14N, RSA_SHA1, EXC_C14N, SHA1, digest))

    signature = _b64(fiel.sign_sha1(signed_info(True).encode()))
    return (
        '<s:Envelope xmlns:s="%s" xmlns:u="%s"><s:Header>'
        '<o:Security xmlns:o="%s" s:mustUnderstand="1">'
        '<u:Timestamp u:Id="_0"><u:Created>%s</u:Created><u:Expires>%s</u:Expires></u:Timestamp>'
        '<o:BinarySecurityToken u:Id="%s" ValueType="%s" EncodingType="%s">%s</o:BinarySecurityToken>'
        '<Signature xmlns="%s">%s<SignatureValue>%s</SignatureValue><KeyInfo><o:SecurityTokenReference>'
        '<o:Reference ValueType="%s" URI="#%s"/></o:SecurityTokenReference></KeyInfo></Signature>'
        '</o:Security></s:Header><s:Body><Autentica xmlns="http://DescargaMasivaTerceros.gob.mx"/></s:Body>'
        '</s:Envelope>'
        % (NS_SOAP, NS_WSU, NS_WSSE, created, expires, token_id, X509_VALUE_TYPE, B64_ENCODING,
           fiel.cert_b64, NS_DS, signed_info(False), signature, X509_VALUE_TYPE, token_id)
    )


def build_signed_request(fiel: Fiel, op_tag: str, inner_tag: str, attrs: dict, children=()) -> str:
    """Arma un sobre SOAP cuyo nodo <des:inner_tag> lleva la firma enveloped.

    children: [(contenedor, elemento, [valores])], p. ej. ("RfcReceptores", "RfcReceptor", [...]).
    """
    env = etree.Element("{%s}Envelope" % NS_SOAP, nsmap={"s": NS_SOAP, "des": NS_DES})
    etree.SubElement(env, "{%s}Header" % NS_SOAP)
    body = etree.SubElement(env, "{%s}Body" % NS_SOAP)
    op = etree.SubElement(body, _des(op_tag))
    inner = etree.SubElement(op, _des(inner_tag))
    for k, v in attrs.items():
        if v not in (None, ""):
            inner.set(k, str(v))
    for container, tag, values in children:
        if values:
            c = etree.SubElement(inner, _des(container))
            for v in values:
                etree.SubElement(c, _des(tag)).text = v

    digest = _b64(hashlib.sha1(_c14n(op)).digest())  # aún sin <Signature>

    sig = etree.SubElement(inner, _ds("Signature"), nsmap={None: NS_DS})
    si = etree.SubElement(sig, _ds("SignedInfo"))
    etree.SubElement(si, _ds("CanonicalizationMethod"), Algorithm=EXC_C14N)
    etree.SubElement(si, _ds("SignatureMethod"), Algorithm=RSA_SHA1)
    ref = etree.SubElement(si, _ds("Reference"), URI="")
    etree.SubElement(etree.SubElement(ref, _ds("Transforms")), _ds("Transform"), Algorithm=ENVELOPED)
    etree.SubElement(ref, _ds("DigestMethod"), Algorithm=SHA1)
    etree.SubElement(ref, _ds("DigestValue")).text = digest
    sv = etree.SubElement(sig, _ds("SignatureValue"))
    x509 = etree.SubElement(etree.SubElement(sig, _ds("KeyInfo")), _ds("X509Data"))
    iss = etree.SubElement(x509, _ds("X509IssuerSerial"))
    etree.SubElement(iss, _ds("X509IssuerName")).text = fiel.issuer_name
    etree.SubElement(iss, _ds("X509SerialNumber")).text = fiel.serial
    etree.SubElement(x509, _ds("X509Certificate")).text = fiel.cert_b64
    sv.text = _b64(fiel.sign_sha1(_c14n(si)))
    return etree.tostring(env, encoding="unicode")


# ---------------------------------------------------------------- cliente

def _first(root, local):
    r = root.xpath("//*[local-name()='%s']" % local)
    return r[0] if r else None


class SatClient:
    def __init__(self, fiel: Fiel, rfc: str, timeout=(15, 120)):
        self.fiel = fiel
        self.rfc = rfc.upper()
        self.timeout = timeout
        self._token = None
        self._token_exp = datetime.min.replace(tzinfo=timezone.utc)

    def _post(self, url_key, action, xml, token=None, timeout=None):
        headers = {"Content-Type": "text/xml;charset=UTF-8", "Accept": "text/xml",
                   "SOAPAction": action}
        if token:
            headers["Authorization"] = 'WRAP access_token="%s"' % token
        try:
            r = requests.post(URLS[url_key], data=xml.encode("utf-8"), headers=headers,
                              timeout=timeout or self.timeout)
        except requests.RequestException as e:
            raise SatError("No se pudo conectar con el SAT: %s" % e)
        try:
            root = etree.fromstring(r.content, etree.XMLParser(resolve_entities=False, no_network=True,
                                                               huge_tree=True))
        except etree.XMLSyntaxError:
            raise SatError("Respuesta inesperada del SAT (HTTP %s)." % r.status_code)
        fault = _first(root, "Fault")
        if fault is not None:
            msg = _first(fault, "faultstring")
            raise SatError("El SAT rechazó la petición: %s" % (msg.text if msg is not None else "Fault"),
                           codigo=str(r.status_code))
        return root

    def token(self):
        now = datetime.now(timezone.utc)
        if self._token and now < self._token_exp - timedelta(seconds=30):
            return self._token
        root = self._post("auth", ACTIONS["auth"], build_auth_request(self.fiel, now))
        el = _first(root, "AutenticaResult")
        if el is None or not (el.text or "").strip():
            raise SatError("El SAT no devolvió token de autenticación.")
        self._token, self._token_exp = el.text.strip(), now + timedelta(minutes=5)
        return self._token

    def solicitar(self, direccion, ini: datetime, fin: datetime, tipo_solicitud="CFDI",
                  tipo_comprobante=None, estado="Vigente", complemento=None,
                  rfc_contraparte=None, uuid=None):
        """direccion: 'emitidos' | 'recibidos'. Fechas hora de México, sin zona."""
        attrs = {
            "RfcSolicitante": self.rfc,
            "FechaInicial": ini.strftime("%Y-%m-%dT%H:%M:%S"),
            "FechaFinal": fin.strftime("%Y-%m-%dT%H:%M:%S"),
            "TipoSolicitud": tipo_solicitud,
            "TipoComprobante": tipo_comprobante,
            "EstadoComprobante": estado,
            "Complemento": complemento,
            "UUID": uuid,
        }
        children = ()
        if direccion == "emitidos":
            op = "SolicitaDescargaEmitidos"
            attrs["RfcEmisor"] = self.rfc
            children = (("RfcReceptores", "RfcReceptor", [rfc_contraparte] if rfc_contraparte else []),)
        elif direccion == "recibidos":
            op = "SolicitaDescargaRecibidos"
            attrs["RfcReceptor"] = self.rfc
            attrs["RfcEmisor"] = rfc_contraparte
        else:
            raise ValueError("direccion inválida")
        xml = build_signed_request(self.fiel, op, "solicitud", attrs, children)
        root = self._post("solicita", ACTIONS[direccion], xml, token=self.token())
        res = _first(root, op + "Result")
        if res is None:
            raise SatError("Respuesta de solicitud sin resultado.")
        return {"id_solicitud": res.get("IdSolicitud") or "", "cod_estatus": res.get("CodEstatus") or "",
                "mensaje": res.get("Mensaje") or ""}

    def verificar(self, id_solicitud):
        xml = build_signed_request(self.fiel, "VerificaSolicitudDescarga", "solicitud",
                                   {"IdSolicitud": id_solicitud, "RfcSolicitante": self.rfc})
        root = self._post("verifica", ACTIONS["verifica"], xml, token=self.token())
        res = _first(root, "VerificaSolicitudDescargaResult")
        if res is None:
            raise SatError("Respuesta de verificación sin resultado.")
        paquetes = [e.text.strip() for e in res.xpath(".//*[local-name()='IdsPaquetes']") if e.text]
        return {
            "cod_estatus": res.get("CodEstatus") or "",
            "estado_solicitud": int(res.get("EstadoSolicitud") or 0),
            "codigo_estado": res.get("CodigoEstadoSolicitud") or "",
            "numero_cfdis": int(res.get("NumeroCFDIs") or 0),
            "mensaje": res.get("Mensaje") or "",
            "paquetes": paquetes,
        }

    def descargar(self, id_paquete) -> bytes:
        xml = build_signed_request(self.fiel, "PeticionDescargaMasivaTercerosEntrada", "peticionDescarga",
                                   {"IdPaquete": id_paquete, "RfcSolicitante": self.rfc})
        root = self._post("descarga", ACTIONS["descarga"], xml, token=self.token(), timeout=(15, 600))
        resp = _first(root, "respuesta")
        if resp is not None and (resp.get("CodEstatus") or "5000") != "5000":
            raise SatError(resp.get("Mensaje") or "Error al descargar el paquete.", codigo=resp.get("CodEstatus"))
        pkg = _first(root, "Paquete")
        if pkg is None or not (pkg.text or "").strip():
            raise SatError("El SAT no devolvió contenido para el paquete %s." % id_paquete)
        return base64.b64decode(pkg.text)
