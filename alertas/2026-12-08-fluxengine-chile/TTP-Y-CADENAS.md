# TTPs y cadenas de ataque

**NIGHT CREW · ATT&CK Enterprise · 09-12-2026 · Versión 1.8**

El estudio utiliza muestras extraídas de equipos controlados, artefactos y registros asociados, contrastados con fuentes públicas. Se omiten identidades y detalles de los entornos de origen.

La investigación distingue la cadena reconstruida, el mecanismo de FluxEngine descrito públicamente y las ramas de distribución correlacionadas. No se ha demostrado explotación de una vulnerabilidad de software concreta, ni ejecución sin interacción del usuario. El abuso de protocolos y binarios legítimos forma parte de la cadena.

## 1. Cadena reconstruida

**Señuelo judicial → acceso directo hacia ZIP remoto por WebDAV → archivo/script ejecutado mediante Windows Script Host → intérprete AutoIt firmado y renombrado más script → persistencia Run e inicio → envíos posteriores desde Outlook.** [L1–L4](FUENTES.md#l1)

Se preservó el destino WebDAV, el intérprete y script, accesos directos, registro y actividad de ejecución. La distribución posterior está respaldada por MIME y auditoría de envío. Las imágenes documentales ilustran mensajes analizados; no se presentan como el origen de cada muestra. La instalación de FluxEngine en cada receptor no se deduce de la entrega de un correo.

Las [imágenes saneadas del aviso](README.md#evidencia-visual-y-correlación) muestran los señuelos y el [diagrama de la cadena](assets/cadena.svg) resume las etapas. No contienen destinatarios ni identidades personales.

## 2. Cadena de entrega y control reportada públicamente

| Etapa | Secuencia reportada | Evidencia y alcance |
| :--- | :--- | :--- |
| Entrega | Correo / enlace o PDF → falso visor judicial → redirección y `search-ms:` → WebDAV / ZIP. | Kometa describe estos mecanismos. Raiku aporta el conjunto de distribución; no identifica su carga. No todas las etapas se reproducen en cada muestra del conjunto analizado. [K1](FUENTES.md#k1), [R1](FUENTES.md#r1) |
| Variante scriptlet | LNK → `cmd.exe` → flujo alternativo de datos → `regsvr32` / `scrobj.dll` → scriptlet. | Variante reportada por harperjohns; el salto hasta FluxEngine se vincula por infraestructura. El aporte U1 también describe SCT y Squiblydoo. [T2034984](FUENTES.md#t2034984), [U1](FUENTES.md#u1) |
| Carga FluxEngine | `dhlib.dll`, exportación `InitModule` → contenedor `d3dx9_43.bin` → descifrado AES → payload en `attrib.exe`. | Análisis estático externo; no se ejecuta ni se descarga aquí el contenedor. [T2034978](FUENTES.md#t2034978) |
| Configuración | API de Cloudflare → valores TXT de `ip.<zona>` y `lurlsource.<zona>` → IP de control y ubicación de la carga. | Nombres usados como claves de consulta; pueden funcionar sin DNS público. Se omiten credenciales. [T2034976](FUENTES.md#t2034976) |
| Control | TCP 9000 para órdenes / JSON y TCP 9002 para pantalla. | Funciones descritas por código; la asociación de la IP publicada tiene confianza 75 % en la fuente, sin captura de tráfico que lo demuestre en las evidencias analizadas. [T2034973](FUENTES.md#t2034973), [T2034974](FUENTES.md#t2034974) |
| Redistribución | Cliente con funciones de contactos y reenvío mediante Outlook/Thunderbird. | Capacidad publicada para otro binario; los registros asociados documentan envíos mediante Outlook, sin probar que se ejecutó esa implementación exacta. [T2034982](FUENTES.md#t2034982), [L2](FUENTES.md#l2) |

## 3. Documento Compartido y otras ramas

**Documento Compartido → `pdf-0bb4bcb5.eastus2.cloudapp.azure[.]com` → mecanismo de distribución del conjunto público.** El mismo host aparece en correos analizados y en Raiku. Esa coincidencia respalda distribución relacionada; no acredita la misma carga en cada fecha o destinatario.

Los otros 18 FQDN de Raiku se conservan completos en el catálogo, incluida la variante WeTransfer. Una rama adicional de cotizaciones coincide con otro FQDN y HELO; se clasifica como relación de distribución. La línea de facturas no tiene un nexo técnico suficiente. No se suman ambas como infecciones FluxEngine.

**Sin ClickFix observado en la cadena reconstruida.** El mecanismo corresponde a [T1204.002](https://attack.mitre.org/techniques/T1204/002/), ejecución de un archivo. No se documenta el copiar/pegar código de [T1204.004](https://attack.mitre.org/techniques/T1204/004/). Water Saci también opera ramas por correo: este rasgo no lo descarta ni lo atribuye. [Comparación de actores](ACTORES-CANDIDATOS.md).

## Campañas y operadores: límite de la correlación

El señuelo judicial es reutilizable. Los conjuntos FluxEngine, Mispadu/URSA, distribución Azure y Casbaneiro/Horabot se mantienen diferenciados según su evidencia. Un mismo actor puede usar varias cadenas y actores distintos pueden compartir una técnica. La similitud no demuestra que se haya buscado confundir investigadores. [Comparación de conjuntos y mecanismos](CAMPANAS-Y-VARIANTES.md).

## 4. Matriz de técnicas

**29 mapeos** con estado de evidencia y fuente: [descargar CSV](ttp.csv). «Código extraído» indica comportamiento presente en artefactos, sin afirmar ejecución exitosa. «Capacidad publicada» o «reportado» no se transforma en impacto demostrado. Las tácticas son categorías ATT&CK, no efectos necesariamente alcanzados.

Se contrastaron los identificadores, nombres y tácticas con el [STIX oficial vigente de MITRE](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack.json). Se usa **T1684.001** para suplantación: el antiguo T1656 está revocado. Se conservan las tácticas actuales, incluidas Stealth y Defense Impairment. Su presencia en el catálogo no demuestra elevación de privilegios ni deterioro efectivo de defensas en el material analizado.

| Técnica | Táctica | Estado y conducta | Fuente |
| :--- | :--- | :--- | :--- |
| [T1566.002 · Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) | Initial Access | **observado en evidencias:** Correos de Documento Compartido con enlace a host externo. No identifica al operador. | [L2](FUENTES.md#l2) · [L3](FUENTES.md#l3) |
| [T1566.001 · Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) | Initial Access | **reportado publico:** PDF adjuntos con enlace en la línea pública de distribución. No implica que el primer mensaje del entorno de origen de la muestra fuera un adjunto. | [R1](FUENTES.md#r1) |
| [T1684.001 · Impersonation](https://attack.mitre.org/techniques/T1684/001/) | Stealth | **evidencias y publicaciones:** Uso de identidad y apariencia judicial como señuelo. No identifica al operador. | [L3](FUENTES.md#l3) · [K1](FUENTES.md#k1) · [A1](FUENTES.md#a1) |
| [T1204.002 · Malicious File](https://attack.mitre.org/techniques/T1204/002/) | Execution | **observado en evidencias:** Apertura de archivo malicioso y cadena de ejecución conservada. La reconstrucción se apoya en archivos, artefactos y registros preservados. No se clasifica como copia/pegado de comandos. | [L1](FUENTES.md#l1) |
| [T1059.005 · Visual Basic](https://attack.mitre.org/techniques/T1059/005/) | Execution | **código extraído:** VBS preservados y ejecución mediante Windows Script Host en la cadena. La presencia de cada VBS no demuestra ejecución en cada equipo. | [L1](FUENTES.md#l1) · [L4](FUENTES.md#l4) |
| [T1059.003 · Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | Execution | **reportado publico:** LNK público invoca cmd antes del scriptlet. Esa variante se relaciona con FluxEngine por infraestructura; no se hereda todo su comportamiento al conjunto de muestras analizadas. | [T2034984](FUENTES.md#t2034984) |
| [T1218.010 · Regsvr32](https://attack.mitre.org/techniques/T1218/010/) | Stealth | **reportado publico y aportado:** Uso de regsvr32 y scrobj.dll para cargar un scriptlet SCT. Squiblydoo es ejecución por binario legítimo; no evidencia ClickFix. | [T2034977](FUENTES.md#t2034977) · [U1](FUENTES.md#u1) |
| [T1105 · Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | Command and Control | **artefacto extraído y reporte:** Destino WebDAV del acceso directo y descarga de etapas descrita públicamente. Se distingue una URL configurada de una transferencia exitosa. | [L1](FUENTES.md#l1) · [K1](FUENTES.md#k1) · [T2034972](FUENTES.md#t2034972) |
| [T1547.001 · Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | Persistence;Privilege Escalation | **observado en evidencias:** Valor Run y acceso directo de inicio hacia intérprete y script. No identifica al operador. | [L1](FUENTES.md#l1) |
| [T1112 · Modify Registry](https://attack.mitre.org/techniques/T1112/) | Defense Impairment;Persistence | **observado en evidencias:** Entradas de configuración FluxEngine y persistencia preservadas. El registro de configuración no demuestra por sí solo robo de datos. | [L1](FUENTES.md#l1) |
| [T1047 · Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047/) | Execution | **código extraído:** Scriptlets con recolección WMI del sistema, BIOS y entorno. Análisis estático: no se afirma ejecución de cada consulta en cada receptor. | [L4](FUENTES.md#l4) |
| [T1082 · System Information Discovery](https://attack.mitre.org/techniques/T1082/) | Discovery | **código extraído:** Perfilador forma campos de sistema operativo, fabricante, modelo y BIOS. No identifica al operador. | [L4](FUENTES.md#l4) · [A2](FUENTES.md#a2) |
| [T1033 · System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/) | Discovery | **código extraído:** Perfilador construye campo user junto con información del host. Valores personales se omiten. Código presente no demuestra exfiltración exitosa. | [L4](FUENTES.md#l4) · [A2](FUENTES.md#a2) |
| [T1497.001 · System Checks](https://attack.mitre.org/techniques/T1497/001/) | Stealth;Discovery | **código extraído y reporte:** Comprobaciones de VM y entorno en perfilador y reportes de terceros. No convierte cada consulta WMI en una técnica evasiva: se considera el uso del resultado. | [L4](FUENTES.md#l4) · [I1](FUENTES.md#i1) |
| [T1614 · System Location Discovery](https://attack.mitre.org/techniques/T1614/) | Discovery | **reportado publico y aportado:** Georrestricción y perfilado por país en la entrega. El servicio de geolocalización es legítimo; no identifica la ubicación del operador. | [K1](FUENTES.md#k1) · [R1](FUENTES.md#r1) · [U1](FUENTES.md#u1) |
| [T1027 · Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) | Stealth | **reportado publico:** Contenedor cifrado y scripts/cargas ofuscadas descritos por investigadores. No se publica como una propiedad comprobada de todos los archivos extraídos. | [T2034972](FUENTES.md#t2034972) · [I1](FUENTES.md#i1) |
| [T1140 · Deobfuscate/Decode Files or Information](https://attack.mitre.org/techniques/T1140/) | Stealth | **reportado publico:** El loader descifra el contenedor antes de cargar el cliente. No identifica al operador. | [T2034978](FUENTES.md#t2034978) |
| [T1055.012 · Process Hollowing](https://attack.mitre.org/techniques/T1055/012/) | Stealth;Privilege Escalation | **reportado publico:** Cargador inserta el payload en attrib.exe según análisis de código. No se demuestra elevación de privilegios: es la táctica de catálogo, no un resultado de la investigación. | [T2034978](FUENTES.md#t2034978) · [T2034979](FUENTES.md#t2034979) |
| [T1564.004 · NTFS File Attributes](https://attack.mitre.org/techniques/T1564/004/) | Stealth | **reportado publico:** Variante LNK utiliza un flujo alternativo de datos antes de regsvr32. La continuidad entre LNK y loader no está demostrada por hashes en esa referencia. | [T2034984](FUENTES.md#t2034984) |
| [T1102.001 · Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/) | Command and Control | **reportado publico:** API de Cloudflare devuelve configuración TXT con IP y UrlSource. No es equivalente a C2 mediante consultas DNS públicas; bloquear solo el nombre TXT puede resultar insuficiente. | [T2034976](FUENTES.md#t2034976) |
| [T1095 · Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) | Command and Control | **reportado publico:** Canales TCP propios de control y pantalla en puertos 9000/9002. Asignación basada en implementación reportada; sin captura del protocolo en las evidencias analizadas. JSON no implica HTTP. | [T2034973](FUENTES.md#t2034973) · [T2034974](FUENTES.md#t2034974) |
| [T1113 · Screen Capture](https://attack.mitre.org/techniques/T1113/) | Collection | **capacidad publicada:** Cliente con transmisión de pantalla H.264/JPEG. No se acredita una captura ni transferencia de pantalla en el conjunto de muestras analizadas. | [T2034974](FUENTES.md#t2034974) · [T2034982](FUENTES.md#t2034982) |
| [T1087.003 · Email Account](https://attack.mitre.org/techniques/T1087/003/) | Discovery | **capacidad publicada:** Recolección de direcciones/contactos de Outlook y Thunderbird descrita en el cliente. Envíos documentados no prueban extracción completa de la libreta ni recolección del contenido del buzón. | [T2034982](FUENTES.md#t2034982) |
| [T1534 · Internal Spearphishing](https://attack.mitre.org/techniques/T1534/) | Lateral Movement | **observado en evidencias:** Envíos maliciosos internos posteriores mediante el cliente de correo. No acredita ejecución o infección en destinatarios. Los envíos externos corresponden a otra distribución por phishing. | [L2](FUENTES.md#l2) |
| [T1539 · Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) | Credential Access | **comportamiento reportado en campanas:** Robo de cookies descrito por Kometa e Intellroom para sus análisis. El material revisado no permite confirmar ni descartar extracción efectiva de datos. Una etiqueta de sandbox no demuestra un robo exitoso ni su destino. | [K1](FUENTES.md#k1) · [I1](FUENTES.md#i1) |
| [T1555 · Credentials from Password Stores](https://attack.mitre.org/techniques/T1555/) | Credential Access | **comportamiento reportado en campanas:** Acceso a credenciales almacenadas descrito en reportes públicos. No se afirma robo efectivo en los entornos analizados ni una implementación concreta para cada navegador. | [I1](FUENTES.md#i1) · [A2](FUENTES.md#a2) |
| [T1003 · OS Credential Dumping](https://attack.mitre.org/techniques/T1003/) | Credential Access | **etiqueta sandbox reportada:** Intellroom comunica esta etiqueta de sus reportes públicos de sandbox. NIGHT CREW no verificó las operaciones subyacentes y no lo presenta como capacidad demostrada mediante las muestras. | [I1](FUENTES.md#i1) |
| [T1586.002 · Email Accounts](https://attack.mitre.org/techniques/T1586/002/) | Resource Development | **reportado publico:** Raiku describe envío por buzones legítimos comprometidos. El material analizado documenta la emisión autenticada posterior; no cómo se comprometió cada remitente externo. | [R1](FUENTES.md#r1) |
| [T1583.003 · Virtual Private Server](https://attack.mitre.org/techniques/T1583/003/) | Resource Development | **reportado publico:** Despliegue de VM Azure para distribuir señuelos. No indica que Azure ni sus clientes en general sean maliciosos. | [R1](FUENTES.md#r1) |

## 5. Detección que conserva el contexto

- **Correo y acceso inicial:** señuelo judicial/documento + FQDN exacto o patrón conocido + descarga/apertura de archivo. SPF/DKIM/DMARC válido no garantiza legitimidad ni descarta abuso del buzón.
- **Ejecución y persistencia:** archivo LNK/VBS/SCT + Windows Script Host o regsvr32 + intérprete AutoIt renombrado y script + valor Run/inicio. Un binario firmado puede formar parte de la ejecución.
- **Control:** proceso anómalo y red correlacionados con los destinos históricos; distinguir resolución, consulta API, conexión y transferencia. `attrib.exe` aislado no acredita hollowing.
- **Propagación:** auditoría de envíos, MIME y sesión del cliente correlacionados con la secuencia del endpoint. Envío interno no equivale a ejecución del receptor.

Las [consultas KQL existentes](deteccion.kql) continúan siendo apoyo complementario. El catálogo ampliado no se convierte automáticamente en lista de bloqueo ni en reglas probadas en un tenant.

## 6. Límites del mapeo y del impacto

No se asigna T1560 «Archive Collected Data» por recibir un ZIP de entrega: falta recopilación y archivado de datos robados. Tampoco se asigna secuestro de sesión efectivo por la mera capacidad de obtener cookies, ni extracción completa de buzón por observar envíos. No se afirma una CVE o elevación de privilegios.

Captura de pantalla, credenciales, cookies y control remoto son riesgos y comportamientos publicados. El material revisado **no permite confirmar ni descartar** exfiltración, robo de sesiones o acceso a banca, ClaveÚnica, Microsoft, redes sociales o intranets. El mapeo no demuestra esos resultados.

[Catálogo](CATALOGO-IOC.md) · [Actores candidatos](ACTORES-CANDIDATOS.md) · [Registro de fuentes](FUENTES.md) · [Volver al aviso](README.md)
