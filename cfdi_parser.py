"""Lectura de campos de un CFDI (XML) versiones 3.2, 3.3 y 4.0."""
from datetime import datetime
from decimal import Decimal, InvalidOperation

from lxml import etree

_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False,
                          remove_comments=True, remove_pis=True)


class CfdiError(Exception):
    pass


def _attr(el, name, default=""):
    if el is None:
        return default
    for n in (name, name.lower(), name[0].lower() + name[1:]):
        v = el.get(n)
        if v is not None:
            return v.strip()
    return default


def _num(v):
    try:
        return float(Decimal(v)) if v not in (None, "") else 0.0
    except InvalidOperation:
        return 0.0


def _one(root, xpath):
    r = root.xpath(xpath)
    return r[0] if r else None


def parse_cfdi(xml_bytes: bytes) -> dict:
    try:
        root = etree.fromstring(xml_bytes, _PARSER)
    except etree.XMLSyntaxError as e:
        raise CfdiError("XML mal formado: %s" % e)
    if etree.QName(root).localname != "Comprobante":
        raise CfdiError("El XML no es un CFDI (no tiene nodo Comprobante).")

    tfd = _one(root, ".//*[local-name()='TimbreFiscalDigital']")
    uuid = _attr(tfd, "UUID").upper()
    if not uuid:
        raise CfdiError("El CFDI no tiene timbre fiscal (UUID).")

    emisor = _one(root, "./*[local-name()='Emisor']")
    receptor = _one(root, "./*[local-name()='Receptor']")
    imp = _one(root, "./*[local-name()='Impuestos']")

    def suma(grupo, nodo, codigo):
        total = 0.0
        for n in root.xpath("./*[local-name()='Impuestos']/*[local-name()='%s']/*[local-name()='%s']"
                            % (grupo, nodo)):
            if _attr(n, "Impuesto") == codigo:
                total += _num(_attr(n, "Importe"))
        return round(total, 6)

    fecha = _attr(root, "Fecha")
    try:
        dt = datetime.fromisoformat(fecha)
    except ValueError:
        raise CfdiError("Fecha inválida: %r" % fecha)

    moneda = _attr(root, "Moneda") or "MXN"
    tc = _num(_attr(root, "TipoCambio")) or 1.0
    total = _num(_attr(root, "Total"))
    total_mxn = total if moneda == "MXN" else round(total * tc, 2)

    complementos = sorted({etree.QName(c).localname
                           for c in root.xpath("./*[local-name()='Complemento']/*")
                           if etree.QName(c).localname != "TimbreFiscalDigital"})

    return {
        "uuid": uuid,
        "version": _attr(root, "Version"),
        "serie": _attr(root, "Serie"),
        "folio": _attr(root, "Folio"),
        "fecha": dt.strftime("%Y-%m-%dT%H:%M:%S"),
        "anio": dt.year,
        "mes": dt.month,
        "tipo_comprobante": _attr(root, "TipoDeComprobante"),
        "forma_pago": _attr(root, "FormaPago"),
        "metodo_pago": _attr(root, "MetodoPago"),
        "moneda": moneda,
        "tipo_cambio": tc,
        "subtotal": _num(_attr(root, "SubTotal")),
        "descuento": _num(_attr(root, "Descuento")),
        "total": total,
        "total_mxn": total_mxn,
        "emisor_rfc": _attr(emisor, "Rfc").upper(),
        "emisor_nombre": _attr(emisor, "Nombre"),
        "emisor_regimen": _attr(emisor, "RegimenFiscal"),
        "receptor_rfc": _attr(receptor, "Rfc").upper(),
        "receptor_nombre": _attr(receptor, "Nombre"),
        "receptor_regimen": _attr(receptor, "RegimenFiscalReceptor"),
        "uso_cfdi": _attr(receptor, "UsoCFDI"),
        "iva_trasladado": suma("Traslados", "Traslado", "002"),
        "ieps_trasladado": suma("Traslados", "Traslado", "003"),
        "iva_retenido": suma("Retenciones", "Retencion", "002"),
        "isr_retenido": suma("Retenciones", "Retencion", "001"),
        "total_trasladados": _num(_attr(imp, "TotalImpuestosTrasladados")),
        "total_retenidos": _num(_attr(imp, "TotalImpuestosRetenidos")),
        "complementos": ",".join(complementos),
    }
