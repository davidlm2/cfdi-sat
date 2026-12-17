# CFDI SAT local

App local (Flask + SQLite) que descarga del SAT los CFDI **emitidos y recibidos** de varios RFC usando el
servicio oficial de **Descarga Masiva** (v1.5), los guarda en una base de datos con registro mes por mes,
permite filtrarlos y exportarlos a XML.

Todo corre en tu computadora (`127.0.0.1`). Lo único que sale a internet son las llamadas al SAT.

## Requisitos
- Python 3.10 o superior
- La **e.firma** (`.cer`, `.key` y contraseña) de cada RFC. No sirve el CSD (sellos de facturación).

## Cómo iniciar
- **Windows:** doble clic en `iniciar.bat`
- **Mac/Linux:** `./iniciar.sh`

La primera vez crea un entorno virtual e instala `flask`, `requests`, `lxml` y `cryptography`.
Se abre el navegador en http://127.0.0.1:8765.

## Uso
1. **RFC y claves** → guarda por cada RFC su **e.firma** (`.cer`, `.key` y contraseña; el RFC se lee del certificado) y/o su **clave CIEC**. Puedes dar solo una o las dos, y completar la otra después. «Ver claves» muestra las claves guardadas (se limpian al cerrar). La descarga del SAT usa **solo la e.firma**; la CIEC se guarda cifrada para tenerla a la mano, y un RFC sin e.firma aparece en el registro pero no se descarga.
2. **Registro mensual** → elige RFC, emitidos/recibidos y rango de meses → *Solicitar al SAT*.
   El SAT responde de forma asíncrona (minutos a horas). Deja la app abierta: verifica sola cada minuto,
   descarga los paquetes y guarda los XML. Si la cierras, retoma al volver a abrirla.
3. **CFDIs** → filtros por RFC, tipo, fechas, emisor/receptor, UUID, monto, moneda, método de pago, complemento
   y texto libre. Los totales por tipo de comprobante se recalculan con el filtro.
4. **Exportar** (siempre sobre lo filtrado):
   - **XML originales (.zip)**: `RFC/emitidos|recibidos/AAAA-MM/UUID.xml`
   - **Resumen en un XML**: un solo archivo con los datos clave de cada CFDI
   - **CSV** para Excel
   - XML individual: botones *ver* y *.xml* en cada fila
5. **Importar XML/ZIP** → para CFDIs que ya tengas (portal del SAT, sistema de facturación). Detecta
   emitido/recibido y omite repetidos.

## Datos y seguridad
- Todo vive en la carpeta `data/`: `cfdi.db` (SQLite), `secret.key` (llave que cifra las contraseñas) y
  `flask.secret`. **Respalda `data/` completa** y no la compartas: quien tenga `cfdi.db` + `secret.key` puede
  usar tus e.firmas.
- La contraseña de cada e.firma y la CIEC se guardan cifradas (Fernet) para poder verificar y descargar en segundo plano.
- La app solo acepta conexiones locales, protege los formularios contra CSRF y lee los XML sin resolver
  entidades externas.
- *Eliminar* un RFC borra su e.firma, su registro mensual y todos sus CFDIs.

## Límites del SAT que conviene conocer
- Solo se pueden pedir los últimos **5 años** más el actual.
- Paquetes disponibles **72 horas**; cada uno se puede bajar **2 veces**.
- Solicitudes con **los mismos parámetros**: máximo 2 de por vida. Por eso los meses ya descargados no se
  vuelven a pedir salvo que marques *volver a solicitar*.
- Si un mes excede el tope del SAT (código 5003), la app parte el rango a la mitad automáticamente.
- Se piden CFDI con estado **Vigente**. Los cancelados no vienen en el XML de recibidos.

## Interfaz
Diseño con Bootstrap 5 (incluido en `static/vendor/`, no necesita internet). Tiene modo claro y oscuro con el botón de la luna/sol en la barra superior, se adapta a pantallas pequeñas, y en «CFDIs» los filtros avanzados se despliegan con «Más filtros».

## Pruebas
```
python -m unittest discover -s tests -v
```
Levanta un SAT simulado que **verifica las firmas XMLDSig** de cada petición y recorre el flujo completo
(alta de RFC, solicitud con división de rango, verificación, descarga, filtros, exportaciones, importación).
Esto valida el armado y firmado de los mensajes, pero no sustituye una prueba con el SAT real.

## Estructura
```
app.py          rutas web y arranque
sat_client.py   cliente SOAP del SAT (autenticación, solicitud, verificación, descarga)
fiel.py         lectura de e.firma y firma RSA-SHA1
sync.py         cola de trabajos, verificación periódica, descarga e ingesta
cfdi_parser.py  lectura de CFDI 3.2 / 3.3 / 4.0
db.py           esquema SQLite, cifrado de contraseñas, filtros
exporter.py     exportación ZIP / XML resumen / CSV
templates/ static/ tests/
static/vendor/  Bootstrap 5.3.3 y Bootstrap Icons 1.11.3 (MIT), incluidos: la interfaz funciona sin internet
```
