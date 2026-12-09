# Catálogo consolidado de indicadores y observables

**NIGHT CREW · Corte de investigación: 09-12-2026 · Versión 1.8**

**162 valores únicos**, con fuente, función, estado, uso y límites: [descargar CSV completo](catalogo-indicadores.csv). Incluye los 26 indicadores del inventario de muestras, los 14 contextuales y los valores de las fuentes correlacionadas. Una fila puede reunir varias fuentes; no equivale a una infección ni a una prueba independiente.

El alcance es el phishing judicial chileno, Documento Compartido y la infraestructura relacionada en las fuentes revisadas. No representa todos los IOC existentes de Mispadu, de FluxEngine o de cada actor en el mundo. Los dominios de las ramas públicas de Azure se conservan como distribución; no se asigna FluxEngine a todo ese conjunto. [Registro y dependencias de las fuentes](FUENTES.md).

La confianza de cada observable describe su identidad, función o relación técnica según la fuente. **No es una calificación de atribución de actor.** El dictamen nominal está en la [matriz de atribución](ACTORES-CANDIDATOS.md).

El catálogo conserva conjuntos con relaciones de distinto alcance: no todos los valores identifican una misma carga u operador. [Campañas y variantes](CAMPANAS-Y-VARIANTES.md).

## Uso de los datos

- **Muestra primaria:** observable preservado y revisado. El contacto con un dominio no se deduce solo de que figure en código.
- **Público reportado / histórico:** observación de un tercero, con fecha y fuente. No implica vigencia actual.
- **Aportado:** valor adicional recibido para esta revisión; se conserva sin adjudicarlo a una fuente que no lo publica.
- **Patrón, componente reutilizable o servicio legítimo:** requiere contexto. No es una lista de bloqueo.
- **Candidato / descarte:** queda visible para no perder trazabilidad, sin convertirlo en infraestructura confirmada.

Las direcciones de destinatarios, remitentes que podrían ser terceros comprometidos, datos WHOIS personales y valores de usuario/equipo se omiten. Los dominios de entrega y C2 sí se muestran desarmados. Se generalizan identificadores de seguimiento y una ruta extensa de descarga. No se publican muestras ni secretos.

## Cobertura de las listas revisadas

| Conjunto | Cobertura |
| :--- | :--- |
| Muestras y artefactos | 26 indicadores originales, 14 contextuales y tres hashes auxiliares coincidentes. Doce artefactos adicionales preservan referencias saneadas. |
| ANCI | Las tablas de ACF26-01178 y ACF26-01233; sus URL personales se generalizan. La IP CDN y los componentes legítimos conservan esa condición. |
| Intellroom | Sus seis dominios principales, tres IP históricas, un hash y patrones. Dos candidatos adicionales quedan como referencia sin nexo causal. |
| ThreatFox / harperjohns | Los 14 registros 2034971–2034984, más observables explícitos en sus comentarios. |
| Raiku | Los 19 FQDN, seis IP, dos HELO, nueve hashes y señuelos de su tabla. |
| Kometa | Dos dominios finales, host Azure judicial y mecanismos de entrega descritos. |
| Aporte adicional | Redirector, dos IP, cinco hashes, URL judicial generalizada y marcadores de host recibidos el 09-12. |

**Comprobación relevante:** ACF26-01178 publica `pjud[.]online`, `remoto[.]painelst[.]com`, enlaces de entrega y dos hashes. El redirector `portal-unificado-sentencias-b0cfbdde...`, sus dos IP y los cinco hashes nuevos no constan en esa tabla: se registran bajo U1. Que el hash de AutoIt coincida no vuelve malicioso al intérprete.

## Catálogo por tipo

### binary_marker · 2

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `InitModule` | marcador loader | [T2034978](FUENTES.md#t2034978) | patron publico; correlacionar con loader |
| `d3dx9_43.bin` | marcador loader | [T2034978](FUENTES.md#t2034978) | patron publico; correlacionar con loader |

### directory · 1

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `C:\zoinxaor\` | artefacto de muestra | [L1](FUENTES.md#l1) | muestra primaria; buscar y correlacionar |

### domain · 44

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `b-pdf-fab7ad92[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `drazicro[.]com[.]br` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `f-pdf-6e9000f8[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `goktoday[.]com` | resolucion historica incierta | [I1](FUENTES.md#i1) | candidato sin nexo causal; referencia no bloqueo |
| `ip[.]drazicro[.]com[.]br` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `ip[.]taguje[.]com[.]br` | clave TXT IP C2 | [T2034976](FUENTES.md#t2034976) | lookup API no contacto host; buscar en consultas API |
| `kucoins-signin[.]com` | senuelo cripto relacionado por fuente | [I2](FUENTES.md#i2) | publico reportado; buscar y correlacionar |
| `lurlsource[.]drazicro[.]com[.]br` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `lurlsource[.]taguje[.]com[.]br` | clave TXT UrlSource | [T2034976](FUENTES.md#t2034976) | lookup API no contacto host; buscar en consultas API |
| `nota-fical-online[.]lat` | entrega scriptlet relacionada | [T2034977](FUENTES.md#t2034977) | publico reportado; buscar y correlacionar |
| `oficinajudicialvirtual-eab83510[.]westus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `oficinajudicialvirtual[.]online` | contexto de contencion;entrega y recoleccion | [L1](FUENTES.md#l1) · [A2](FUENTES.md#a2) | contextual analisis;publico reportado; correlacionar no bloqueo automatico;buscar y correlacionar |
| `painel[.]painelst[.]com` | panel historico | [I2](FUENTES.md#i2) | publico reportado; buscar y correlacionar |
| `painelst[.]com` | contexto de contencion;dominio panel | [L1](FUENTES.md#l1) · [I2](FUENTES.md#i2) | contextual analisis;publico reportado; correlacionar no bloqueo automatico;buscar y correlacionar |
| `pdf-0bb4bcb5[.]eastus2[.]cloudapp[.]azure[.]com` | entrega documento;distribucion Azure | [L2](FUENTES.md#l2) · [L3](FUENTES.md#l3) · [R1](FUENTES.md#r1) | muestras y fuentes publicas;cluster distribucion publico; buscar y correlacionar;hunting FQDN historico |
| `pdf-538925b1[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-56514c50[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-801bc101[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-acess[.]online` | fachada reportada | [I2](FUENTES.md#i2) | publico reportado; buscar y correlacionar |
| `pdf-b1f607a6[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-bd74b9bd[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-f9117d50[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-ff3b2f9d[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-unico[.]lat` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `pdf-viewer-628843fd[.]westus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-viewer-687502b3[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-viewer-aabcbcc8[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-viewer-ccff92fd[.]eastus[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-viewer-d0bffedb[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pdf-viewer-e56777c1[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pejud-38de5074[.]eastus2[.]cloudapp[.]azure[.]com` | distribucion Azure | [R1](FUENTES.md#r1) | cluster distribucion publico; hunting FQDN historico |
| `pjud-be7bd0ec[.]westus[.]cloudapp[.]azure[.]com` | distribucion Azure;entrega judicial | [R1](FUENTES.md#r1) · [K1](FUENTES.md#k1) | cluster distribucion publico;publico reportado; hunting FQDN historico;buscar y correlacionar |
| `pjud-cl[.]lat` | recoleccion definida en SCT | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `pjud-cl[.]online` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `pjud-pdf[.]lat` | contexto de contencion;entrega judicial | [L1](FUENTES.md#l1) · [K1](FUENTES.md#k1) | contextual analisis;publico reportado; correlacionar no bloqueo automatico;buscar y correlacionar |
| `pjud-portal[.]online` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `pjud[.]online` | contexto de contencion;entrega judicial;entrega historica | [L1](FUENTES.md#l1) · [A1](FUENTES.md#a1) · [I2](FUENTES.md#i2) | contextual analisis;publico reportado; correlacionar no bloqueo automatico;buscar y correlacionar |
| `pjudctt[.]lat` | contexto de contencion | [L1](FUENTES.md#l1) | contextual analisis; correlacionar no bloqueo automatico |
| `pjudportal[.]lat` | contexto de contencion;entrega judicial | [L1](FUENTES.md#l1) · [K1](FUENTES.md#k1) | contextual analisis;publico reportado; correlacionar no bloqueo automatico;buscar y correlacionar |
| `portal-unificado-sentencias-b0cfbdde[.]westus[.]cloudapp[.]azure[.]com` | redirector aportado | [U1](FUENTES.md#u1) | aportado no corrob externo; hunting con procedencia |
| `portal-unificado-sentencias[.]lat` | entrega WebDAV;entrega inicial | [L1](FUENTES.md#l1) · [U1](FUENTES.md#u1) | muestra primaria;aportado no corrob externo; buscar y correlacionar;hunting con procedencia |
| `portal-unificado-sentencias[.]online` | recoleccion definida en SCT | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `remoto[.]painelst[.]com` | panel y carga reportados;descarga reportada;panel y carga;panel y carga FluxEngine | [T2034971](FUENTES.md#t2034971) · [A1](FUENTES.md#a1) · [I2](FUENTES.md#i2) | publica y resolucion preservada;publico reportado; buscar y correlacionar |
| `taguje[.]com[.]br` | zona dead drop API | [T2034976](FUENTES.md#t2034976) | publico reportado; buscar y correlacionar |

### email_marker · 1

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `PORTALPJUD0002678` | marcador senuelo judicial | [L1](FUENTES.md#l1) | documental analizado; buscar y correlacionar |

### filename · 1

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `GOJTrTOE.lnk` | persistencia inicio | [L1](FUENTES.md#l1) | muestra primaria; buscar y correlacionar |

### filename_pattern · 6

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `DOC-KVMPAS.zip` | artefacto reportado | [I2](FUENTES.md#i2) | patron publico; detectar con proceso y ruta |
| `Documento_Compartido_*.pdf!` | senuelo documento | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |
| `Documento_partilhado_*.pdf!` | senuelo documento | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |
| `Fwd_ Documento_Compartido_*.pdf` | senuelo documento | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |
| `PJud1774PDF-*.zip` | artefacto reportado | [I2](FUENTES.md#i2) | patron publico; detectar con proceso y ruta |
| `dhlib.dll` | artefacto reportado | [I2](FUENTES.md#i2) | patron publico; detectar con proceso y ruta |

### host_marker · 8

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `HKCU\Software\HWiNFO32\Sens` | bsource | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `HOLLOW_DIR` | variable heredada | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `SERVER_IP` | variable heredada | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `SemAppsHumanos` | cadena anti analisis | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `URL_SOURCE` | variable heredada | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `api_source_erro` | cadena DLL | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `dns_nao_encontrado` | cadena DLL | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |
| `download_fail` | cadena DLL | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar no firma validada |

### host_or_url_pattern · 3

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `/files/<dominio>/<id>/` | WebDAV ZIP | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar con cadena |
| `/registrar.php?acao=log&status=` | telemetria perfilador | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar con cadena |
| `C:\[a-z]{8}\[a-z]{8}.exe C:\[a-z]{8}\[a-z]{8}` | AutoIt y script nombre variable | [U1](FUENTES.md#u1) | aportado no corrob externo; correlacionar con cadena |

### ip_port · 4

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `156[.]73[.]57[.]2:9000` | C2 cliente anterior | [T2034983](FUENTES.md#t2034983) | publico reportado; buscar y correlacionar |
| `72[.]167[.]150[.]114:9000` | C2 control reportado;C2 control JSON | [T2034973](FUENTES.md#t2034973) | publica;publico reportado; buscar y correlacionar |
| `72[.]167[.]150[.]114:9002` | C2 pantalla reportado;C2 pantalla | [T2034973](FUENTES.md#t2034973) · [T2034974](FUENTES.md#t2034974) | publica;publico reportado; buscar y correlacionar |
| `72[.]167[.]47[.]112:9000` | C2 anterior | [T2034975](FUENTES.md#t2034975) | publico reportado; buscar y correlacionar |

### ipv4 · 17

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `147[.]182[.]141[.]171` | IP sibling no verificada | [I3](FUENTES.md#i3) | candidato sin nexo causal; referencia no bloqueo |
| `149[.]28[.]96[.]219` | SMTP aportado | [U1](FUENTES.md#u1) | aportado no corrob externo; hunting con procedencia |
| `156[.]73[.]57[.]2` | contexto de contencion;C2 anterior | [L1](FUENTES.md#l1) · [T2034983](FUENTES.md#t2034983) | contextual analisis;historico publico; correlacionar no bloqueo automatico;hunting historico no bloqueo automatico |
| `158[.]94[.]209[.]196` | IP previa 27 29 agosto | [I2](FUENTES.md#i2) | historico publico; hunting historico no bloqueo automatico |
| `172[.]67[.]143[.]109` | sitio descarga segun aviso | [A2](FUENTES.md#a2) | servicio compartido; no bloquear ip CDN |
| `20[.]230[.]31[.]62` | VM Azure historica | [R1](FUENTES.md#r1) | historico publico; hunting historico no bloqueo automatico |
| `20[.]237[.]227[.]243` | VM Azure historica | [R1](FUENTES.md#r1) | historico publico; hunting historico no bloqueo automatico |
| `20[.]7[.]35[.]149` | VM Azure historica | [R1](FUENTES.md#r1) | historico publico; hunting historico no bloqueo automatico |
| `20[.]97[.]238[.]71` | VM Azure historica | [R1](FUENTES.md#r1) | historico publico; hunting historico no bloqueo automatico |
| `4[.]227[.]218[.]217` | VM Azure historica | [R1](FUENTES.md#r1) | historico publico; hunting historico no bloqueo automatico |
| `45[.]67[.]139[.]228` | SMTP reportado | [A2](FUENTES.md#a2) | publico reportado; hunting historico no bloqueo automatico |
| `52[.]186[.]137[.]13` | VM Azure historica | [R1](FUENTES.md#r1) | historico publico; hunting historico no bloqueo automatico |
| `52[.]250[.]248[.]81` | IP redirector Azure aportada | [U1](FUENTES.md#u1) | aportado no corrob externo; hunting con procedencia |
| `64[.]202[.]189[.]143` | IP remoto historia compartida | [I2](FUENTES.md#i2) | historico publico; hunting historico no bloqueo automatico |
| `64[.]202[.]189[.]173` | IP painel historica | [I2](FUENTES.md#i2) | historico publico; hunting historico no bloqueo automatico |
| `72[.]167[.]150[.]114` | resolucion panel noviembre | [T2034971](FUENTES.md#t2034971) | historico publico; hunting historico no bloqueo automatico |
| `72[.]167[.]47[.]112` | contexto de contencion;C2 anterior | [L1](FUENTES.md#l1) · [T2034983](FUENTES.md#t2034983) | contextual analisis;historico publico; correlacionar no bloqueo automatico;hunting historico no bloqueo automatico |

### mutex · 1

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `Global\misge_single_instance_7F3A` | mutex cliente anterior | [T2034983](FUENTES.md#t2034983) | publico reportado; buscar y correlacionar |

### process_pattern · 1

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `attrib.exe con actividad de red o vida prolongada` | hollowing reportado | [T2034978](FUENTES.md#t2034978) · [U1](FUENTES.md#u1) | comportamiento publico y aportado; correlacionar arbol memoria y red |

### protocol_pattern · 1

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `search-ms:` | apertura recurso remoto | [K1](FUENTES.md#k1) · [U1](FUENTES.md#u1) | patron publico y aportado; correlacionar con WebDAV y archivo |

### registry_path · 2

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `HKCU\Software\FluxEngine\Desktop` | identidad familia;src taskm | [L1](FUENTES.md#l1) · [U1](FUENTES.md#u1) · [T2034983](FUENTES.md#t2034983) | muestra primaria;publico y aportado; buscar y correlacionar |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | persistencia AutoIt | [L1](FUENTES.md#l1) | muestra primaria; correlacionar con valor y binario |

### sha256 · 47

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `01af2f7049e1562023835ddcbffea76e265ed2906e140ba8a200eb41d37ebf8d` | dhlib.dll septiembre | [T2034981](FUENTES.md#t2034981) | publico reportado; buscar y correlacionar |
| `0308f63951e10230b46ec104fe3c0f3ec122c44761cf73653f127be9d87186b1` | PJud1774PDF-XLXM38.zip | [I1](FUENTES.md#i1) · [I2](FUENTES.md#i2) | publico reportado; detectar artefacto reportado |
| `049ec1bc2fdef3b8d8b1dc037f586bf9f01d725cdbc5d06e954c08e7740d2675` | acceso directo judicial | [L1](FUENTES.md#l1) | muestra primaria; buscar y correlacionar |
| `0d9f70a26e71cdbc19d4472249a5b441e1c8ab0f1518bbbd10852010f7a6f5ce` | EML portugues | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `206d0de2fe74165879efc47a5bd0ed6dbb1379320f6531e03e77e1ab77de9b08` | turbojpeg.dll auxiliar | [L1](FUENTES.md#l1) · [A2](FUENTES.md#a2) | componente reutilizable; contexto no bloquear hash aislado |
| `24b17acd464267be9b6bd2562938835cc61db1b1d4458c357d4e85f5f6682faf` | artefacto cadena judicial zip | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `399e0d8bba108efaf2bfb9c67584b1fd6dcd22c63b0faf6c50e3cba97435ff53` | artefacto cadena judicial sct | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `434ad7da09f46099dc10b0c47ef6250c9233285553c03bb2cb4108abf8899c2f` | artefacto cadena judicial sct | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `4524bf328220faa3f2262cf162915ce2a9f1742a9ed7345ee2804c580f6c2dec` | artefacto cadena judicial zip | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `595605e919de68ca64caf052da1f22c6c12ecc3583a178cb96a7d1fbae24ebb4` | script gndawprg | [A2](FUENTES.md#a2) | publico reportado; detectar artefacto reportado |
| `5cd06aeb918e994d1cf56ba670f6fbf5b9cc9fc64e3602ce016f485635a57513` | artefacto cadena judicial vbs | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `5dac71cbdb2d7dd5cc92bb548d1239ee60d10647078934e07c061dc89f02980c` | artefacto cadena judicial sct | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `6a9ded132c050747ae5f233a91fc84c6bbee4e91950636f5fe077bf48acdca30` | dhlib.dll septiembre | [T2034979](FUENTES.md#t2034979) | publico reportado; buscar y correlacionar |
| `6e6d4084c6c2f3035c2fbda4daf4b705a06938d73bf91f402552b6d4ab522d9b` | LNK relacion infraestructura | [T2034984](FUENTES.md#t2034984) | publico reportado; buscar y correlacionar |
| `70356c4aecc827fd56844d1aa4b9c1919baa5c0f259435f40642a8500cd0ad5b` | artefacto cadena judicial sct | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `7040370d8d09dc735d3ae9a77fe4b4c8e3f97c64efb60d4a962337fd6b16b114` | dhlib.dll septiembre | [T2034980](FUENTES.md#t2034980) | publico reportado; buscar y correlacionar |
| `79077df3c342fa070315a5544cbf77112ffcfe6db539dfc3e9093f354e7e9854` | PJUD1774-2026-VDZHHP.vbs aportado | [U1](FUENTES.md#u1) | aportado no recalculado; buscar hash aportado |
| `7a827d11c3603c1d48ee31b9f8eadc056c7fd71912bb3e16e6769abed9fe407b` | script malicioso | [L1](FUENTES.md#l1) | muestra primaria; buscar y correlacionar |
| `7dd05e91533543b6bad4904f1ac4c58a73a110cec8641a867d62d9bb6cd55bbb` | EML TGR | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `89583a8d5d2ef9ec225cd8c1bb8291a8a9d2ce5c1a4bdd0bbd4fe31bfe047406` | PDF Documento Compartido | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `9c37e1aae7f19148aef910db7deb0fd70a73b0d7e645d2f735b6c0bb898ae8d6` | EML portugues | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `9c9f3fc14cd36930461220bff78969c44951b43411d89dd49b5db3613b271850` | VBS judicial | [A2](FUENTES.md#a2) | publico reportado; detectar artefacto reportado |
| `a6f42d1c69aba9e7a8e1c6484cb99bba143516d308ba1f486d66d087ae17efdb` | artefacto cadena judicial zip | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `afb34df46903969455e704433acece8fc9ca3062e42338a464c13ac5b7efb6cb` | EML citacion judicial | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `b1313dd95eaf63f33f86f72f09e2ecd700d11159a8693210c37470fcb84038f7` | MSIMGSIZ.DAT | [A2](FUENTES.md#a2) | publico reportado; detectar artefacto reportado |
| `b640d042e3d42d3d9d96ed328b7d28f16c156f337918baab3adee2f950945ed8` | a3x aportado | [U1](FUENTES.md#u1) | aportado no recalculado; buscar hash aportado |
| `bdd2b7236a110b04c288380ad56e8d7909411da93eed2921301206de0cb0dda1` | AutoIt3 legitimo renombrado | [L1](FUENTES.md#l1) · [A2](FUENTES.md#a2) · [A1](FUENTES.md#a1) · [U1](FUENTES.md#u1) | componente reutilizable; contexto no bloquear hash aislado |
| `c166aaae1e83c635bd4c0f0d0571a956b73b18d60f99444dba6cc759eadc3019` | ZIP aportado | [U1](FUENTES.md#u1) | aportado no recalculado; buscar hash aportado |
| `c345c9a1c8bfb92f44e901708ec689871eedfdfdaf1fd8fd0d1f7de46cf40909` | artefacto cadena judicial zip | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `c3dc04853487b4a8f0e25a9527c250c45de5f8ba8153ec5e0c83ad834a0c81de` | DLL inyectora aportada | [U1](FUENTES.md#u1) | aportado no recalculado; buscar hash aportado |
| `c424a715e3861bc18e0c8223f3dfd909dc4a77a82b9c5a5a135b8d49bac7e8c6` | cliente descifrado | [T2034982](FUENTES.md#t2034982) | publico reportado; buscar y correlacionar |
| `c90ebd5fbcc704da2655fdf715ca27627503347d3533007709861e24e87728a7` | EML TGR | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `cd2f07e47e98e52472bd744912edc9e9e645b544f5e612e2f38f89b7acb1e064` | WebView2Loader.dll auxiliar | [L1](FUENTES.md#l1) · [A2](FUENTES.md#a2) | componente reutilizable; contexto no bloquear hash aislado |
| `d58c219f6104bf87c6d5662b96646ca215f0f289fd9d80204669e2e774c3afba` | a3.zip | [A2](FUENTES.md#a2) | publico reportado; detectar artefacto reportado |
| `d751e376b3cf4a60ded8950e63d87c8bf1f8bd0614bf0d8f8e22c1714d9bdee0` | PJud1774PDF-14753W.lnk | [A1](FUENTES.md#a1) | publico reportado; detectar artefacto reportado |
| `d88135613cd2cd09dbb6646d9e4a18b968cfb39a3ac5769dca751af7687bff41` | cliente anterior 7hfobg.exe | [T2034983](FUENTES.md#t2034983) | publico reportado; buscar y correlacionar |
| `daf8b320ad426bf17f7840eb349cbd6f509dcfd1cc567f7b92189de1d760ab72` | acceso directo persistencia | [L1](FUENTES.md#l1) | muestra primaria; buscar y correlacionar |
| `dc60f22fc59a7c3cb51b97661ad69f42d3028538c0044b248fc9681487c0b433` | dhlib.dll octubre | [T2034978](FUENTES.md#t2034978) | publico reportado; buscar y correlacionar |
| `decc0768a659b2c8dde272d6fd48617f7b0eca005097ffdbcf9d43b39a74ff3a` | artefacto cadena judicial zip | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `e07b8265fd2961eee94fd38c7987bcdb54eab3f9bfa74c3bb183f719ba4351f9` | EML citacion judicial | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `e3745ac59f63d8984e14a620ee0198e87b399bb14134da9109897b436641cf2d` | ZIP judicial | [A2](FUENTES.md#a2) | publico reportado; detectar artefacto reportado |
| `e7adf41fea5fc559a3dfee7fea11400e9fb11c612f2a44c6b52ed9e31b83f0f7` | SCT instalador aportado | [U1](FUENTES.md#u1) | aportado no recalculado; buscar hash aportado |
| `ea1e5a368f020e633a866fa6adad3c4026deca13ca361001dda587cdcdbd631e` | artefacto cadena judicial vbs | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `f49888fa1bffb18dbc4dad4e402f0fd2068c5655e5c34e73e1d36383b8c3256e` | PDF Documento Compartido | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `f874ef05334f98d8480086f37ea3305ac52c26fb715f8e816ab8d53086ca2016` | HTML puerta escritorio | [R1](FUENTES.md#r1) | cluster distribucion publico; buscar artefacto |
| `faf7285bbab9a947e1894f0bc28748b81c440dbb432f3477a32b3f475e714891` | artefacto cadena judicial vbs | [L4](FUENTES.md#l4) | muestra primaria; buscar y correlacionar |
| `fd20fa9578d0b796b58182e2a5144034a702440ba03d8f38b70eaa5fadb816f0` | a2.zip | [A2](FUENTES.md#a2) | publico reportado; detectar artefacto reportado |

### smtp_helo · 2

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `46.151.180.30` | marcador programa envio | [R1](FUENTES.md#r1) | patron publico; buscar cabeceras |
| `MiLLz3p` | marcador programa envio | [R1](FUENTES.md#r1) | patron publico; buscar cabeceras |

### subject_pattern · 4

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `Citacion para comparecimiento ante el tribunal de justicia` | senuelo correo | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |
| `Notificacion de Cobro Judicial - TGR` | senuelo correo | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |
| `Su deuda previsional se encuentra en etapa prejudicial` | senuelo correo | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |
| `Um contacto partilhou alguns documento(s) consigo` | senuelo correo | [R1](FUENTES.md#r1) | patron publico; correlacionar con URL |

### url · 5

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `hxxp://ip-api[.]com/line/` | geolocalizacion reportada | [U1](FUENTES.md#u1) | servicio legitimo abusado; buscar contexto no bloquear servicio |
| `hxxps://remoto[.]painelst[.]com/api/source-file.php?f=d3dx9_43.bin` | contenedor payload | [T2034972](FUENTES.md#t2034972) | publico reportado; buscar y correlacionar |
| `hxxps://remoto[.]painelst[.]com/template/source/3A14/en-us` | ruta cliente anterior | [T2034971](FUENTES.md#t2034971) · [T2034983](FUENTES.md#t2034983) | publico reportado; buscar y correlacionar |
| `hxxps://share[.]google/MEowjDkNM6DUSi8ax` | redireccion reportada | [A1](FUENTES.md#a1) | publico reportado; buscar URL exacta no bloquear servicio |
| `hxxps://www[.]mediafire[.]com/file/u8td67was3k4die/file` | descarga reportada | [A1](FUENTES.md#a1) | publico reportado; buscar URL exacta no bloquear servicio |

### url_path_pattern · 7

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `/DocuSign?CHILEPJUD?acess=<valor>&uid=<id>` | senuelo falso documento | [A2](FUENTES.md#a2) | patron publico; detectar con dominio y contexto |
| `/gerar/gerar.php` | generacion redireccion | [K1](FUENTES.md#k1) · [U1](FUENTES.md#u1) | patron publico y aportado; detectar con dominio y contexto |
| `/h/estagio1.php` | backend reportado | [I2](FUENTES.md#i2) | patron publico; detectar con dominio y contexto |
| `/h/modulo.php?f=` | backend reportado | [I2](FUENTES.md#i2) | patron publico; detectar con dominio y contexto |
| `/registrar.php?acao=log` | backend reportado | [I2](FUENTES.md#i2) | patron publico; detectar con dominio y contexto |
| `/registrar.php?acao=log&status=au3_init_ok&pc=<equipo>&user=<usuario>` | telemetria instalacion | [A2](FUENTES.md#a2) | patron publico; detectar con dominio y contexto |
| `/registrar.php?dominio=<dominio>&pc=<equipo>&user=<usuario>&os=<SO>&vm=<valor>&lang=<valor>&mf=<valor>&md=<valor>&bios=<valor>&vmr=<valor>&av=<valor>` | perfilador once campos | [A2](FUENTES.md#a2) | patron publico; detectar con dominio y contexto |

### url_pattern · 5

| Observable desarmado | Función | Fuentes | Estado / uso |
| :--- | :--- | :--- | :--- |
| `hxxps://api[.]cloudflare[.]com/client/v4/<recurso>` | consulta configuracion TXT reportada | [T2034976](FUENTES.md#t2034976) | servicio legitimo abusado; correlacionar proceso y claves consulta |
| `hxxps://download1323[.]mediafire[.]com/<ruta>/u8td67was3k4die/815840Cont08910-OB5Akplxv_Ofcl.zip` | ubicacion ZIP reportada | [A1](FUENTES.md#a1) | publico reportado; buscar ruta no bloquear servicio |
| `hxxps://nota-fical-online[.]lat/d/<id>` | scriptlet en LNK | [T2034977](FUENTES.md#t2034977) | publico reportado; detectar con dominio y contexto |
| `hxxps://pjudportal[.]lat/DocuSign?CHILEPJUD?acess=<valor>&uid=<id>` | URL aportada generalizada | [U1](FUENTES.md#u1) | aportado no corrob externo; buscar y correlacionar |
| `hxxps://www[.]tomwymt[.]com/dcKEvLkYP06P.php?tipo=inv&wpM=<valor>&LC=<marca>&fu=<valor>` | comprobacion reportada | [A1](FUENTES.md#a1) | publico reportado; buscar ruta |

## Exclusiones y precisión

No se importan listas globales dinámicas de Mispadu: pueden contener tráfico legítimo y campañas sin nexo con este caso. No son IOC de esta operación los servidores de nombres de Cloudflare, los dominios oficiales de las marcas suplantadas ni cada vecino de una IP compartida. Una IP con pocos dominios indexados tampoco queda demostrada como dedicada.

Los marcadores de DLL aportados sirven para orientar análisis estático; no se anuncia una firma YARA probada. ZIP y scripts pueden variar por entrega: combinar infraestructura, procesos, registro y contexto del correo. Los hashes de HTML/PDF/EML identifican esos artefactos, no necesariamente un ejecutable malicioso.

[Actores candidatos](ACTORES-CANDIDATOS.md) · [TTPs y cadenas](TTP-Y-CADENAS.md) · [Volver al aviso](README.md)
