<div align="center">

<img src="assets/alerta.svg" width="100%" alt="NIGHT CREW: dictamen de atribución del phishing judicial en Chile. FluxEngine identificado con alta confianza; vínculo contextual con TA2725 de baja confianza." />

<p><strong><a href="CORRELACION.md">Correlación</a> · <a href="CATALOGO-IOC.md">Catálogo completo</a> · <a href="ACTORES-CANDIDATOS.md">Actores candidatos</a> · <a href="TTP-Y-CADENAS.md">TTPs y cadenas</a> · <a href="#imágenes-de-los-correos">Imágenes</a></strong></p>

</div>

# Phishing judicial en Chile: FluxEngine, infraestructura y actores candidatos

**NIGHT CREW · Cyber Threat Intelligence**<br />
**Publicado:** 8 de diciembre de 2026 · **Actualizado:** 9 de diciembre de 2026 · **Versión:** 1.4<br />
**Evidencia local:** noviembre de 2026, con corte al 2 de diciembre · **Fuentes públicas revisadas:** 8 y 9 de diciembre de 2026.

> **Dictamen de NIGHT CREW:** identificamos el **malware FluxEngine con alta confianza** en la cadena judicial investigada. **TA2725 es el actor de referencia en la inteligencia pública**, pero el operador de la operación local permanece sin atribución nominal. La relación de toda la línea Documento Compartido con el mismo operador es **presunta, con confianza media**.

## Inteligencia consolidada · revisión 1.4

**[162 indicadores y observables](CATALOGO-IOC.md)** · **[CSV completo](catalogo-indicadores.csv)** · **[29 TTPs y cadenas](TTP-Y-CADENAS.md)** · **[Actores candidatos](ACTORES-CANDIDATOS.md)** · **[Fuentes y dependencias](FUENTES.md)**

El catálogo incluye 47 hashes —también componentes reutilizables debidamente separados—, 44 dominios/FQDN, 17 IP, cuatro pares IP/puerto y patrones de host, correo y entrega. Cada fila identifica procedencia, función, confianza, periodo y uso. Es una consolidación de las fuentes revisadas al 09-12-2026; no una lista de bloqueo universal ni todos los IOC mundiales de cada familia.

**Nuevo nexo histórico:** el aviso oficial **ACF26-01178**, de septiembre, e **Intellroom** documentan `pjud[.]online` y `remoto[.]painelst[.]com`. El último nombre también figura en la resolución local preservada y en la investigación pública posterior de FluxEngine. Esto refuerza la relación de infraestructura entre las líneas judiciales descritas como Mispadu/URSA y el caso FluxEngine, sin declarar equivalencia de cargas ni identidad de operador. [ANCI](https://csirt.gob.cl/alertas/acf26-01178/), [Intellroom](https://github.com/intellroom/IoC/tree/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu), [dictamen ampliado](ACTORES-CANDIDATOS.md).

**Candidatos analizados:** TA2725, Malteiro y Augmented Marauder / Water Saci; TA558 como alternativa secundaria. Water Saci también usa ramas por correo: la ausencia de ClickFix no lo excluye. La nueva correlación no permite asignar a uno de ellos autoría local con confianza media o alta.

## Antecedentes y aporte de NIGHT CREW

El phishing que suplanta al Poder Judicial ya había sido advertido por el **CSIRT Nacional/ANCI**, el propio Poder Judicial y otros investigadores. Este análisis aporta la correlación de esos antecedentes con evidencia de ejecución, persistencia y envíos posteriores; no presenta el señuelo como un descubrimiento de NIGHT CREW.

**Alcance:** correlacionar los avisos publicados con los correos, muestras, persistencia, panel y referencias C2 del material aportado. Las consultas de detección son un recurso complementario; su ejecución en un tenant no condiciona esta correlación documental y técnica.

| Antecedente público | Qué permite comparar | Resultado de la correlación |
| :--- | :--- | :--- |
| [CSIRT Nacional/ANCI, ACF26-01178, 03-09-2026](https://csirt.gob.cl/alertas/acf26-01178/) | Clasificación Mispadu, enlaces de entrega y hashes. | Publica `pjud[.]online` y el mismo host `remoto[.]painelst[.]com` preservado localmente por resolución. No demuestra una conexión local al C2. |
| [Intellroom, 14-09-2026](https://github.com/intellroom/IoC/tree/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu) | Panel, dominios de fachada, IP históricas y ZIP. | Mismo host de panel; amplía la historia de infraestructura. Su clasificación Mispadu es una conclusión de la fuente basada principalmente en rutas y reportes públicos. |
| [CSIRT Nacional/ANCI, ACF26-01233, 10-11-2026](https://csirt.gob.cl/alertas/acf26-01233/) | Phishing judicial clasificado allí como **Mispadu/URSA**, con hashes publicados. | Coinciden los bytes de un intérprete AutoIt y dos DLL auxiliares con los preservados localmente. El script principal tiene otro hash. Compartir componentes reutilizables no identifica al actor. |
| [Poder Judicial, 10-11-2026](https://www.pjud.cl/prensa-y-comunicaciones/noticias-del-poder-judicial/150146) | Advertencia sobre correos de Estado Diario y suplantación del SII. | Confirma el antecedente de alertamiento; la temática compartida no demuestra una misma operación. |
| [Kometa Labs, 25-10-2026](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms) | Señuelo judicial, redirección y `search-ms:`/WebDAV. | Su host `pjud-be7bd0ec.westus.cloudapp.azure[.]com` aparece también en Raiku. Existe un puente de infraestructura entre ambas publicaciones. |
| [Raiku Solutions, 11-11-2026](https://raiku.cl/research/falso-cobro-tgr-azure-es) | Infraestructura de distribución y varios señuelos. | El host exacto de Documento Compartido revisado localmente figura en su lista pública. Es un nexo de infraestructura, no una atribución de actor. |
| [Proofpoint, 12-11-2026](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow) | Relación pública actor–malware. | Vincula TA2725 con FluxEngine; no vincula directamente nuestros artefactos con el operador. |

**Resultado de la correlación:** ANCI coincide con el material local en tres componentes y un esquema de once campos de recolección. Kometa y Raiku comparten un host judicial exacto; Raiku y los correos locales comparten el host de Documento Compartido. El conjunto conecta los avisos con herramientas y distribución presentes en la evidencia aportada. La clasificación Mispadu/URSA del aviso oficial se conserva sin equipararla a FluxEngine. La identidad de operador se trata por separado. [Matriz de nexos y dictamen](CORRELACION.md).

<img src="assets/correlacion.svg" width="100%" alt="Correlación: ANCI aporta tres componentes y el esquema de recolección coincidentes; Raiku un host de distribución; Proofpoint el vínculo contextual con TA2725. Dictamen de alta confianza para FluxEngine y baja para la atribución nominal de actor." />

## Identificación del malware y atribución del actor

La evidencia primaria revisada respalda, con **alta confianza**, la identificación de FluxEngine y una cadena de ejecución asociada a un señuelo judicial. También acredita envíos maliciosos desde una sesión autenticada de Outlook hacia destinatarios internos y externos. La relación de la línea «Documento Compartido» con esa operación es de **confianza media**: existe convergencia de infraestructura y de mensajes posteriores, pero no se recuperó el implante en los equipos examinados de esa línea. [L1–L3]

**TA2725 es el actor citado; FluxEngine es el malware identificado.** Proofpoint relaciona esa familia con TA2725. Nuestro juicio de baja confianza sobre el vínculo nominal procede de valorar esa referencia junto con la cadena, los componentes y la infraestructura; no exige que otro investigador atribuya previamente el caso, ni convierte una asociación de familia en autoría demostrada. [Proofpoint, 12-11-2026](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow), [dictamen técnico](CORRELACION.md).

| Afirmación | Evaluación | Fundamento y límite |
| :--- | :--- | :--- |
| Identificación del malware FluxEngine en evidencia local | **Alta confianza** | Artefactos de ejecución, registro, script y persistencia convergentes. [L1] |
| Relación entre señuelo judicial y compromiso | **Alta confianza** | Acceso directo WebDAV, archivo cacheado y secuencia de ejecución; el mensaje inicial concreto del equipo comprometido no se recuperó. [L1] |
| Envíos posteriores desde correo corporativo | **Alta confianza** | Correos originales correlacionados con auditoría de envío de una sesión de Outlook. No prueba automatización ni nuevas infecciones. [L2] |
| Relación operativa de «Documento Compartido» | **Confianza media** | Infraestructura y señuelo coincidentes con los envíos posteriores; sin implante corroborado en los equipos revisados de esa línea. [L2–L3] |
| Vínculo nominal con TA2725 | **Baja confianza; autoría local no establecida** | La evidencia coincide con su contexto operativo público, pero no incluye un nexo discriminante que identifique al operador. |
| Robo de cookies, credenciales o documentos | **No acreditado ni descartado** | No se preservó evidencia suficiente de extracción, descifrado o transferencia atribuible al implante. [L1] |

La confianza expresa solidez de la evidencia; no equivale a severidad. Este aviso describe actividad documentada: **no afirma que los servidores sigan activos en la fecha de publicación**.

## Qué busca y a quién expone

El perfil público de TA2725 es de ciberdelincuencia con fines económicos, asociado a troyanos bancarios y herramientas de acceso remoto. Proofpoint documenta señuelos legales y financieros dirigidos a públicos de habla española y portuguesa. La evidencia local permite alertar sobre equipos Windows y usuarios de correo personal o corporativo en Chile; no permite extender la atribución a todos los mensajes con esas temáticas. [Proofpoint](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow), [L1–L3].

El interés defensivo incluye cuentas bancarias, correo, documentos y aplicaciones accesibles desde el equipo comprometido. **ClaveÚnica, banca e intranets son servicios que conviene revisar si se utilizaron desde ese equipo; no son objetivos específicos demostrados de esta muestra.** Tampoco se acredita una vulneración de esos portales. [L1]

### Modus operandi reportado y resultado observado

| Conducta | Sustento | Estado en el caso analizado |
| :--- | :--- | :--- |
| Control remoto y captura/transmisión de pantalla | La investigación de FluxEngine publicada en ThreatFox describe control y transmisión de pantalla. | Malware identificado y artefactos de persistencia preservados; no se cuantificó captura o transmisión de pantalla. |
| Robo de cookies de sesión y credenciales | Kometa describe este comportamiento para el malware de la campaña judicial que analiza; ANCI caracteriza su muestra como troyano bancario orientado al robo de credenciales. | **No confirmado ni descartado.** No se presenta como una función de la muestra local demostrada por análisis binario. |
| Uso del buzón del usuario comprometido para distribuir nuevos mensajes | Correos originales correlacionados con auditoría de envío de Outlook. | **Observado:** distribución posterior a destinatarios internos y externos. La instalación en cada receptor y la automatización del envío son cuestiones distintas. |

Fuentes de comportamiento: [ThreatFox — control y pantalla](https://threatfox.abuse.ch/ioc/2034973/), [Kometa — cookies y credenciales](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms), [ANCI — ACF26-01233](https://csirt.gob.cl/alertas/acf26-01233/), [L1–L2].

La exposición potencial comprende sesiones o credenciales de **ClaveÚnica, banca, Microsoft, redes sociales e intranets** disponibles desde el equipo. La exfiltración de información y el robo de sesiones **no se confirmaron ni se descartaron**. Estas fuentes describen comportamiento y riesgo; no prueban acceso efectivo a cada uno de esos servicios en el incidente.

## Cadena de ataque

### Ejecución de archivo malicioso; ClickFix no observado

La cadena reconstruida es **señuelo judicial → recurso WebDAV/ZIP → apertura de acceso directo o script → ejecución y persistencia del implante**. Corresponde a ejecución de archivo malicioso, consistente con [MITRE ATT&CK T1204.002](https://attack.mitre.org/techniques/T1204/002/). La evidencia revisada **no presenta instrucciones para copiar y pegar un comando** en Ejecutar, PowerShell o una consola: no clasificamos esta cadena como ClickFix. [L1]

ClickFix induce al usuario a copiar, pegar y ejecutar código con una excusa de verificación o reparación; MITRE lo distingue en [T1204.004](https://attack.mitre.org/techniques/T1204/004/). Un CAPTCHA, un PDF falso o el señuelo judicial aislados no bastan para clasificar una cadena como ClickFix. Tampoco esa diferencia de técnica identifica al actor: otro conjunto de evidencias debe evaluarse por separado.

<img src="assets/cadena.svg" width="100%" alt="Cadena documentada: señuelo judicial; acceso directo a archivo remoto por WebDAV; script e intérprete AutoIt; persistencia de FluxEngine; envíos posteriores por Outlook. El panel y protocolo C2 proceden de referencias públicas." />

1. **Llega el señuelo.** Se presenta como notificación judicial o documento compartido. Las muestras revisadas incluyen cuentas externas y reenvíos personales. Recibirlo en Gmail no demuestra que la cuenta esté comprometida. [L1, L3]
2. **Se desvía al usuario fuera del documento esperado.** Los enlaces conducen a infraestructura ajena a la institución suplantada. Investigaciones públicas en Chile documentan portales falsos, redirecciones y abuso de `search-ms:`/WebDAV. WeTransfer aparece como señuelo en esa investigación pública; no como etapa demostrada del compromiso local. [Kometa Labs](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms), [Raiku Solutions](https://raiku.cl/research/falso-cobro-tgr-azure-es).
3. **Se ejecuta un archivo.** La evidencia local conserva un `.lnk` hacia un ZIP remoto por WebDAV y artefactos de ejecución mediante `wscript.exe`. Un clic al enlace, por sí solo, no acredita esta etapa. [L1]
4. **Se instala persistencia.** Se documentaron un intérprete AutoIt firmado y renombrado, un script acompañante, una entrada `Run`, un acceso directo de inicio y la clave `Software\FluxEngine\Desktop`. El intérprete legítimo aislado no identifica malware. [L1]
5. **Se habilita acceso remoto.** La familia se describe públicamente como RAT bancario. Su panel y canales reportados se detallan abajo; no se atribuye al caso local una transferencia o sesión de control específica sin registros que la demuestren. [ThreatFox](https://threatfox.abuse.ch/ioc/2034973/), [L1]
6. **El correo corporativo vuelve a distribuir el señuelo.** Se verificó emisión desde una sesión autenticada de Outlook hacia contactos internos y externos. Esto respalda propagación por correo; no demuestra extracción de toda la libreta, un gusano autónomo ni una cadena ilimitada de infecciones. [L2]

### Imágenes de los correos

Estas vistas se generaron desde los MIME preservados, con contenido saneado y sin recursos remotos. **Son representaciones documentales, no capturas originales del buzón.** Se retiraron nombres, direcciones personales, destinatarios, identificadores, firmas y rutas de seguimiento. Los dominios de entrega se muestran desarmados. Las cuentas remitentes de terceros no se publican como identidad del atacante.

<img src="assets/correo-judicial.png" width="100%" alt="Representación saneada del correo judicial: invoca al Poder Judicial, presiona para revisar una resolución y contiene un botón hacia un enlace externo. Sin datos personales." />

<img src="assets/correo-documento.png" width="100%" alt="Representación saneada del correo Documento Compartido con su host Azure de entrega, sin destinatarios ni datos personales." />

La vista judicial corresponde a otro destinatario de la línea investigada; no al mensaje inicial no recuperado del equipo comprometido. En la segunda muestra, las cabeceras respaldan envío autenticado por el dominio presentado, sin identificar quién controlaba la cuenta. [L1, L3]

## Panel e infraestructura C2 reportados

| Elemento | Observable histórico | Alcance de la evidencia |
| :--- | :--- | :--- |
| Panel del operador / alojamiento de carga | `remoto[.]painelst[.]com` | ThreatFox lo registra como panel de FluxEngine y host de carga. La evidencia local conserva una resolución del nombre; no acredita por sí sola una conexión C2. |
| IP histórica | `72[.]167[.]150[.]114` | Resolución histórica; no verificada como infraestructura actual. |
| Control | TCP `9000` | Canal JSON descrito por el investigador que reportó el IOC. No observado en la instantánea TCP local revisada. |
| Pantalla remota | TCP `9002` | Canal de vídeo descrito en esa referencia; no prueba captura o transmisión local. |
| Descubrimiento de destino | Registros TXT consultados mediante API de Cloudflare | Mecanismo descrito en la investigación pública; no convierte a Cloudflare en infraestructura maliciosa en general. |

Fuentes: [ThreatFox — panel, registro del 19-11-2026](https://threatfox.abuse.ch/ioc/2034971/), [ThreatFox — canal C2, registro del 19-11-2026](https://threatfox.abuse.ch/ioc/2034973/). El idioma portugués de una interfaz no determina la nacionalidad ni la ubicación del operador. No se visitó el panel ni se descargaron cargas para elaborar esta alerta.

<div align="center">

<img src="assets/panel-acceso-referencia.jpg" width="651" alt="Captura preservada de una pantalla de acceso en portugués, sin credenciales ni datos personales. No muestra URL y no atribuye por sí misma el servidor." />

</div>

**Captura de referencia preservada:** pantalla de acceso, sin credenciales ni datos personales visibles. La imagen no incluye la URL ni demuestra estado actual, capacidades del panel o identidad del operador. La asociación del host con el panel procede de la referencia técnica pública, no del diseño de esta pantalla.

## Indicadores para detección

**[Catálogo ampliado: 162 valores en CSV](catalogo-indicadores.csv)** · **[26 indicadores locales y de referencia](iocs.csv)** · **[12 hashes adicionales verificados](HASHES-ARTEFACTOS.md)** · **[Consultas KQL](deteccion.kql)**

| Tipo / función | Indicador desarmado | Uso y límite |
| :--- | :--- | :--- |
| Entrega judicial | `portal-unificado-sentencias[.]lat` | Preservado en el destino WebDAV del acceso directo. [L1] |
| Recolección definida en SCT | `portal-unificado-sentencias[.]online` · `pjud-cl[.]lat` | Dominios extraídos literalmente de los scriptlets preservados. Su presencia en código no acredita envío efectivo de datos. [L4] |
| Entrega de documento compartido | `pdf-0bb4bcb5.eastus2.cloudapp.azure[.]com` | Host exacto en correos y en la línea de distribución. [L2–L3; Raiku] |
| Panel / carga reportados | `remoto[.]painelst[.]com` | Contexto público e histórico; distinguir resolución de conexión. [ThreatFox; L1] |
| Script malicioso, SHA-256 | `7a827d11c3603c1d48ee31b9f8eadc056c7fd71912bb3e16e6769abed9fe407b` | Hash recalculado desde los bytes preservados, sin ejecución. [L1] |
| Persistencia `.lnk`, SHA-256 | `daf8b320ad426bf17f7840eb349cbd6f509dcfd1cc567f7b92189de1d760ab72` | Acceso directo de inicio; hash recalculado. [L1] |
| Acceso directo judicial, SHA-256 | `049ec1bc2fdef3b8d8b1dc037f586bf9f01d725cdbc5d06e954c08e7740d2675` | Artefacto de la cadena; hash recalculado. [L1] |
| Artefactos locales | `C:\zoinxaor\` · `GOJTrTOE.lnk` · `Software\FluxEngine\Desktop` | Nombres de una muestra; pueden cambiar. Correlacionar con procesos y persistencia. [L1] |
| Marcador de correo | `PORTALPJUD0002678` | Identifica mensajes del señuelo; no demuestra infección. [L1] |

Los doce hashes adicionales corresponden a cinco ZIP, tres VBS y cuatro SCT. Se recalcularon contra los originales, conservando su asociación a cada etapa mediante referencias saneadas. No representan doce infecciones. [Inventario público de artefactos](HASHES-ARTEFACTOS.md).

**Contexto separado:** [indicadores-contextuales.csv](indicadores-contextuales.csv) conserva el origen de las medidas preventivas y los candidatos. El catálogo ampliado incorpora las corroboraciones públicas posteriores sin convertirlas en contactos locales demostrados. `72[.]167[.]47[.]112` y `156[.]73[.]57[.]2`, bloqueados preventivamente en el caso, también figuran como C2 históricos de otra muestra en la investigación pública; no se declara comunicación local con ellos. [ThreatFox, muestra anterior](https://threatfox.abuse.ch/ioc/2034983/).

`drazicro[.]com[.]br` y sus nombres `ip`/`lurlsource` permanecen sin vínculo causal primario corroborado. La variante `pdf-ff3b2f9d.eastus2.cloudapp.azure[.]com` se mantiene fuera de las dos líneas de este aviso. Las direcciones remitentes permanecen bajo reserva: describen mensajes, no la identidad del atacante. La variante WeTransfer se conserva en el catálogo público de distribución, con ese alcance y sin atribuirla automáticamente a FluxEngine.

Los indicadores son históricos y no se comprobaron contra servidores del atacante. Las IP pueden reasignarse. **No bloquear en conjunto Azure, Cloudflare, Gmail, WeTransfer ni AutoIt** por esta alerta. Priorizar hashes maliciosos, FQDN exactos y comportamiento correlacionado; revisar vigencia y dependencias antes de aplicar bloqueos. Una resolución DNS aislada no acredita infección.

## Qué hacer

**Para usuarios:** verificar solicitudes judiciales y documentos inesperados por un canal independiente. No ejecutar accesos directos o scripts presentados como documentos. Si se abrió el archivo, desconectar el equipo de la red y avisar al equipo de seguridad; evitar seguir usando sus sesiones.

**Para equipos de seguridad:**

1. **Contener y preservar.** Aislar el endpoint, conservar los correos originales y la evidencia de procesos, persistencia y red antes de limpiar o reinstalar.
2. **Proteger las identidades.** Desde un dispositivo confiable, restringir el acceso de la cuenta afectada según el procedimiento de respuesta, revocar sesiones y revisar credenciales expuestas. Aplicar el procedimiento de cada servicio; el cambio de contraseña no sustituye todas las medidas de revocación.
3. **Revisar el buzón y sus envíos.** Examinar reglas, reenvíos, delegaciones y aplicaciones autorizadas; correlacionar MIME, seguimiento de mensajes y auditoría. Advertir a destinatarios internos y externos mediante un canal confiable.
4. **Buscar la cadena en otros equipos.** Correlacionar enlaces de correo, apertura de `.lnk`, scripts, intérpretes renombrados y persistencia. Un clic, una entrega o una autenticación SPF/DKIM/DMARC válida no resuelven el estado del equipo.
5. **Recuperar y verificar.** Erradicar o reconstruir el sistema según la investigación, validar controles de aplicación y reglas ASR en el entorno y comprobar que no reaparezca la actividad.

Referencia de respuesta: [Microsoft — recuperación de una cuenta de correo comprometida](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account). Las consultas adjuntas son puntos de partida para investigación; no se presentan como reglas probadas en el entorno del lector.

## Alcance, reservas y revisión

Se contrastaron por separado líneas judiciales, de documentos compartidos, cotizaciones previsionales y facturas. Una de las líneas adicionales comparte un FQDN exacto con una investigación pública: esa coincidencia **no demuestra su carga útil ni su actor**. La otra carece de nexo técnico suficiente. El catálogo ampliado conserva los valores del conjunto de distribución de Raiku con su clasificación propia; no los convierte en IOC de un implante FluxEngine confirmado.

No se acredita robo de cookies, uso de ClaveÚnica, fraude bancario, transferencia de archivos, infección de destinatarios externos ni acceso indebido a otros buzones. Tampoco se descartan por completo mediante la evidencia disponible. Las referencias a esas consecuencias expresan riesgo para orientar la respuesta.

Revisar esta evaluación si aparecen muestras que vinculen las líneas adicionales, telemetría que pruebe extracción de datos o una atribución del operador respaldada por infraestructura o análisis técnico. Los resultados de reputación y las similitudes de idioma o proveedor no sustituyen esa evidencia.

### Procedencia y referencias

**Evidencia bajo reserva, generalizada para este aviso:** L1, artefactos locales de ejecución y persistencia y revisión forense final; L2, MIME de envíos posteriores correlacionados con auditoría del servicio; L3, correos entrantes y registros de entrega y clic de la línea Documento Compartido; L4, doce ZIP/VBS/SCT con hashes verificados y análisis estático de cuatro scriptlets. Se recalcularon hashes de los artefactos citados y se verificó la correlación de envíos. Los originales no se publican; el lector no puede reproducir íntegramente esa parte del análisis con este repositorio.

**Registro completo:** [FUENTES.md](FUENTES.md), con referencias fijadas, dependencias y límites de cada fuente.

**Fuentes públicas:**

- [CSIRT Nacional/ANCI — ACF26-01233](https://csirt.gob.cl/alertas/acf26-01233/), 10-11-2026. Antecedente oficial y comparación de componentes; su clasificación se conserva sin equipararla a FluxEngine.
- [Poder Judicial — advertencia sobre correos fraudulentos](https://www.pjud.cl/prensa-y-comunicaciones/noticias-del-poder-judicial/150146), 10-11-2026. Antecedente de alertamiento institucional.
- [Proofpoint — Europe’s Threat Landscape in 2026](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow), 12-11-2026. Relación documentada entre TA2725 y FluxEngine, motivación y contexto.
- [Kometa Labs — Falso correo del Poder Judicial](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms), 25-10-2026. Señuelo judicial y abuso de mecanismos de Windows.
- [Raiku Solutions — Falso cobro judicial TGR](https://raiku.cl/research/falso-cobro-tgr-azure-es), 11-11-2026, datos actualizados al 13-11. Señuelos e infraestructura de distribución; esa fuente no identifica la familia ni el C2.
- [ThreatFox — remoto.painelst.com](https://threatfox.abuse.ch/ioc/2034971/) y [ThreatFox — 72.167.150.114:9000](https://threatfox.abuse.ch/ioc/2034973/), registros del 19-11-2026. Panel y protocolos reportados por el mismo investigador; no son dos corroboraciones independientes.
- [MITRE ATT&CK — T1204.002](https://attack.mitre.org/techniques/T1204/002/) y [T1204.004](https://attack.mitre.org/techniques/T1204/004/). Distinción entre apertura de archivo y copia/pegado de código malicioso.

**Revisión 1.2:** se emite el dictamen propio, se verifican y añaden doce hashes, dos dominios escritos en los SCT y la coincidencia de once campos de recolección con el aviso oficial. Se distinguen indicadores de la cadena, bloqueos preventivos y candidatos sin corroboración. Se mantiene ejecución de archivo malicioso, sin mecanismo ClickFix observado.

**Corrección editorial 1.2.1:** se distingue expresamente la identificación de FluxEngine como malware de la atribución de actividad al actor TA2725 en el texto, los títulos y las imágenes.

**Revisión 1.4:** se incorporan ANCI ACF26-01178 e Intellroom, 162 observables consolidados, 47 hashes, las listas de distribución públicas, 29 mapeos ATT&CK y la comparación de actores candidatos. Los indicadores adicionales aportados se distinguen de los publicados por ANCI. Se preserva la diferencia entre malware, infraestructura y actor.

**Revisión 1.3:** se centra el alcance en correlacionar los avisos y la evidencia ya aportada. Se incorpora el host exacto compartido por Kometa y Raiku y se distingue comportamiento reportado, propagación observada e impacto no confirmado ni descartado.

---

**NIGHT CREW · Disciplina, rigor e integridad.** Aviso preventivo independiente. No representa una comunicación oficial de las instituciones o marcas mencionadas.

[Volver a alertas](../README.md) · [Volver a CTI](../../README.md)
