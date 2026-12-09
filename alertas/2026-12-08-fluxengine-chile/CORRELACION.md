# Identificación del malware FluxEngine y contraste con el actor TA2725

**NIGHT CREW · Actualizado 09-12-2026 · Revisión 1.6**

El estudio utiliza muestras extraídas de equipos controlados, artefactos y registros asociados, contrastados con fuentes públicas. Se omiten identidades y detalles de los entornos de origen.

**Dictamen de NIGHT CREW:** identificamos el **malware FluxEngine con alta confianza** en la cadena judicial investigada. **TA2725 es el actor de referencia en la inteligencia pública**, pero el operador de la actividad representada por las muestras permanece sin atribución nominal. La relación de toda la línea Documento Compartido con el mismo operador es **presunta, con confianza media**. Este es nuestro juicio sobre la evidencia revisada.

La identificación del malware, la relación entre campañas y la identidad de quien las controla son conclusiones diferentes. El nombre TA2725 corresponde al actor; FluxEngine corresponde al malware. La confianza se asigna por cada afirmación.

**Alcance de esta revisión:** correlacionar las alertas de ANCI y las investigaciones de Kometa, Raiku y Proofpoint con el material ya suministrado: correos, muestras, persistencia, panel y C2. La validación de controles de detección en un tenant es una actividad distinta y no es requisito de este análisis.

## 1. Componentes coincidentes con el aviso oficial

Se compararon los SHA-256 de [CSIRT Nacional/ANCI, ACF26-01233](https://csirt.gob.cl/alertas/acf26-01233/) con los bytes de las muestras extraídas. El aviso del 10-11-2026 clasifica su actividad como **Mispadu/URSA**. Se encontraron estas coincidencias exactas:

| Componente | SHA-256 coincidente | Valor para la correlación |
| :--- | :--- | :--- |
| Intérprete AutoIt renombrado | `bdd2b7236a110b04c288380ad56e8d7909411da93eed2921301206de0cb0dda1` | Igualdad binaria de un intérprete legítimo reutilizable. No identifica el script que ejecuta. |
| `turbojpeg.dll` | `206d0de2fe74165879efc47a5bd0ed6dbb1379320f6531e03e77e1ab77de9b08` | Igualdad binaria de una biblioteca auxiliar; no exclusiva de un operador. |
| `WebView2Loader.dll` | `cd2f07e47e98e52472bd744912edc9e9e645b544f5e612e2f38f89b7acb1e064` | Igualdad binaria de otra biblioteca auxiliar; no acredita por sí sola un implante idéntico. |

**El script acompañante es distinto:** el aviso publica `595605e919de68ca64caf052da1f22c6c12ecc3583a178cb96a7d1fbae24ebb4`; el script extraído tiene SHA-256 `7a827d11c3603c1d48ee31b9f8eadc056c7fd71912bb3e16e6769abed9fe407b`. No se afirma igualdad de carga útil. La diferencia de hash tampoco prueba familias u operadores distintos: puede responder a variaciones de versión, configuración o empaquetado.

**Juicio:** coincidencia de componentes confirmada; posible reutilización de conjunto de herramientas. No confirma identidad de operación o actor ni autoriza a reclasificar el aviso oficial. Estos tres hashes auxiliares **no se incorporan como bloqueos universales** al CSV de IOC: compartirlos no convierte cada archivo en malware.

### Coincidencia estructural en la fase de recolección

Se verificaron los doce hashes adicionales contra los bytes primarios: cinco ZIP, tres VBS y cuatro SCT. Los cuatro SCT definen una URL de recolección con estos campos, en el mismo orden:

```text
dominio, pc, user, os, vm, lang, mf, md, bios, vmr, av
```

Ese esquema coincide con la URL publicada en el aviso oficial. En los SCT extraídos los destinos son `portal-unificado-sentencias[.]online/registrar.php` y `pjud-cl[.]lat/registrar.php`; en el aviso es `oficinajudicialvirtual[.]online/registrar.php`. Se compararon nombres de campos, orden y función, sin divulgar valores de usuarios o equipos. [L4; ACF26-01233]

**Juicio:** la combinación de tres componentes binariamente idénticos y un esquema de recolección coincidente sustenta una relación de herramientas y diseño de la cadena. Es más específica que compartir una temática o la ruta `registrar.php`. Sigue siendo compatible con herramientas reutilizadas por operadores distintos; no establece control común del C2. La presencia de una URL en código prueba su configuración, no una transferencia exitosa. [Doce artefactos verificados](HASHES-ARTEFACTOS.md).

## 2. Infraestructura y entrega

| Comparación | Coincidencia comprobada | Conclusión permitida | Lo que sigue abierto |
| :--- | :--- | :--- | :--- |
| Muestras y artefactos analizados ↔ [Raiku](https://raiku.cl/research/falso-cobro-tgr-azure-es) | FQDN exacto `pdf-0bb4bcb5.eastus2.cloudapp.azure[.]com`. | Nexo de distribución con la infraestructura publicada. | Control por el mismo operador y carga entregada en cada fecha. |
| [Kometa](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms) ↔ [Raiku](https://raiku.cl/research/falso-cobro-tgr-azure-es) | FQDN exacto `pjud-be7bd0ec.westus.cloudapp.azure[.]com`. | Puente de infraestructura entre las dos investigaciones públicas. | No demuestra que todos los destinos de ambos informes sirvieran la misma carga. |
| Muestras y artefactos analizados ↔ Kometa | Cadena compatible de señuelo judicial, recurso remoto y apertura de archivo; enlace con Raiku mediante los FQDN anteriores. | Convergencia de mecanismos y conexión documental de infraestructura. | El dominio WebDAV extraído y los dominios finales descritos por Kometa no son el mismo FQDN. |
| Mensajes de Documento Compartido ↔ envíos documentados en los registros analizados | Mismo host de entrega y patrón de señuelo. | Relación operativa de confianza media. | Instalación de FluxEngine en cada destinatario y automatización del envío. |

Compartir un proveedor, una IP de CDN, el idioma o una apariencia judicial tiene escaso valor identificativo por sí solo. La ruta `registrar.php` se considera junto con el esquema concreto de once campos y los componentes coincidentes. Los FQDN exactos pesan más que un proveedor compartido, pero tampoco identifican por sí solos al administrador.

Una línea adicional de cotizaciones comparte otro FQDN exacto con la lista de Raiku y un HELO documentado en su investigación. Se conserva como correlación de infraestructura: sin carga recuperada no se incorpora a FluxEngine ni se atribuye a TA2725. La línea de facturas no tiene un nexo técnico suficiente. Se omiten los datos de las organizaciones receptoras.

### Síntesis de los nexos

**ANCI ↔ muestras y artefactos analizados:** tres componentes idénticos y once campos de recolección coincidentes. **Kometa ↔ Raiku:** host judicial exacto compartido. **Raiku ↔ correos analizados:** host de Documento Compartido exacto compartido. **Muestras y artefactos analizados ↔ investigación pública de FluxEngine:** artefactos de identidad de familia, persistencia y nombre del panel/C2 reportado, con resolución preservada. **Proofpoint:** relación pública entre el actor TA2725 y el malware FluxEngine.

Estos nexos conectan los avisos con las fases de entrega, implantación y control documentadas en el material aportado. Cada vínculo conserva su tipo: coincidencia binaria, infraestructura, comportamiento o relación actor–malware. No se cuentan todos como pruebas independientes de identidad del operador.

## 2 bis. Septiembre: ANCI ACF26-01178 e Intellroom

Se recuperó y leyó el aviso oficial [ACF26-01178](https://csirt.gob.cl/alertas/acf26-01178/), de 03-09-2026. Su tabla publica **`pjud[.]online` y `remoto[.]painelst[.]com`**, el hash del mismo intérprete AutoIt reutilizable y un acceso directo de hash distinto de las muestras extraídas. La [investigación de Intellroom](https://github.com/intellroom/IoC/tree/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu), fechada 14-09, documenta el mismo host del panel y añade `painel[.]painelst[.]com`, dominios de fachada e IP históricas.

| Nexo | Evidencia | Juicio |
| :--- | :--- | :--- |
| ANCI septiembre ↔ Intellroom | `pjud[.]online` y `remoto[.]painelst[.]com` exactos. | Alta confianza en coincidencia de infraestructura publicada. Las dos fuentes clasifican la actividad como Mispadu. |
| Septiembre ↔ investigación FluxEngine de noviembre | Mismo FQDN `remoto[.]painelst[.]com`, ahora reportado por harperjohns como panel y host de carga FluxEngine. | Relación histórica del nombre confirmada entre informes. No prueba que el control administrativo permaneciera idéntico durante todo el periodo. |
| Muestras y artefactos analizados ↔ host público | Resolución del mismo nombre preservada en los artefactos hacia `72[.]167[.]150[.]114`. | Coincidencia de infraestructura en el conjunto analizado; resolución no equivale a sesión de control. |
| Indicadores adicionales recibidos ↔ ACF26-01178 | El aporte contiene redirector Azure, dos IP y cinco hashes adicionales. | Esos detalles no aparecen en la tabla del aviso oficial. Se conservan bajo U1, sin atribuirlos a ANCI. |

**Resultado:** se amplía el nexo desde componentes y diseño de entrega hasta un nombre de infraestructura exacto compartido entre las fuentes de septiembre, la investigación posterior de FluxEngine y el material analizado. Es un resultado más específico que compartir AutoIt, idioma o proveedor. No resuelve por sí solo la taxonomía Mispadu/URSA frente a FluxEngine ni asigna al actor el control de cada campaña.

**Cronología documental:** septiembre, aviso ANCI e Intellroom; octubre, análisis de entrega de Kometa; noviembre, ACF26-01233, distribución de Raiku, repertorio de TA2725 publicado por Proofpoint, estudio FluxEngine en ThreatFox y artefactos del conjunto analizado. Es una cronología de observaciones; no certifica actividad ininterrumpida.

Los valores, fechas y funciones están en el [catálogo de 162 observables](CATALOGO-IOC.md). La [matriz de actores](ACTORES-CANDIDATOS.md) explica por qué este nuevo nexo fortalece la correlación técnica sin reemplazar TA2725 por un nombre alternativo con confianza injustificada.

## 3. Atribución de actor: juicio propio y confianza

[Proofpoint](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow) documenta que TA2725 utiliza FluxEngine. Valoramos esa referencia junto con el malware identificado, la infraestructura, el diseño de entrega y la correlación de componentes. El resultado es un **vínculo nominal de baja confianza**: ninguna de esas observaciones vincula de forma discriminante el control de esta operación con TA2725.

Se contrastaron también **Malteiro** y **Augmented Marauder / Water Saci**, además de TA558 como alternativa secundaria. Ninguno obtiene confianza media o alta en autoría de las campañas analizadas mediante estas fuentes. [Comparación, anclas técnicas y motivación](ACTORES-CANDIDATOS.md).

Las alternativas que aún encajan con la evidencia son:

- Una misma operación con distintas versiones, cargas o clasificaciones analíticas.
- Operadores distintos que reutilizan bibliotecas, un empaquetado o un servicio de distribución.
- Varias operaciones que comparten temática e infraestructura, sin un control común demostrado.

La identificación de FluxEngine mediante muestras no resuelve la diferencia con la clasificación Mispadu/URSA del aviso oficial. La comparación de los indicadores y componentes disponibles no demuestra que ambas etiquetas correspondan a un mismo binario. Tampoco el diseño de una pantalla de acceso prueba el C2 ni identifica a su administrador.

**Conclusiones sobre el malware, las campañas y el actor:**

| Aspecto analizado | Dictamen de NIGHT CREW | Confianza |
| :--- | :--- | :--- |
| Malware identificado en la cadena judicial | FluxEngine. | Alta en la identificación del malware. |
| Distribución mediante cliente de correo | Emisión autenticada documentada en los registros asociados. | Alta en el vínculo y la emisión; no identifica quién operaba la sesión. |
| Totalidad de Documento Compartido bajo el mismo operador | Relación operativa presunta por host, señuelo y distribución posterior. | Media. |
| Material analizado y aviso ACF26-01233 | Componentes compartidos y esquema de recolección coincidente. | Alta para esas coincidencias; identidad de operación no establecida. |
| TA2725 como autor de la actividad representada por las muestras | Vínculo contextual; no asignamos autoría nominal. | Baja en el vínculo. |

No elevamos la confianza por acumular indicadores que proceden del mismo paquete o del mismo investigador. Tampoco interpretamos que Mispadu y FluxEngine aparezcan en el repertorio público de TA2725 como prueba de que cada muestra de esas familias le pertenece.

## 4. Distinción de ClickFix

En la cadena reconstruida se documenta apertura de archivo malicioso y ejecución de scripts: [T1204.002](https://attack.mitre.org/techniques/T1204/002/). No hay evidencia de la instrucción de copiar/pegar código que caracteriza ClickFix: [T1204.004](https://attack.mitre.org/techniques/T1204/004/).

La clasificación se basa en la secuencia reconstruida a partir de muestras y artefactos preservados. Esta distinción **no significa que FluxEngine o TA2725 nunca puedan aparecer en otra cadena con ClickFix**, ni atribuye otras campañas judiciales que empleen esa técnica.

## 5. Comportamiento reportado y alcance de las observaciones

La investigación pública de FluxEngine describe control remoto y transmisión de pantalla. Kometa describe robo de cookies y credenciales en la campaña judicial de su análisis; el aviso de ANCI describe una carga bancaria. El material analizado confirma malware y envíos posteriores mediante el cliente de correo. La extracción de información, el robo de sesiones y el acceso efectivo a portales **no se confirmaron ni se descartaron**.

El panel, los indicadores C2 y las muestras aportadas forman parte de la correlación efectuada. Su incorporación no equivale por sí sola a demostrar control por un actor nominal o transferencia de datos. Las consultas KQL se conservan como apoyo complementario, sin condicionar el resultado de correlación a su ejecución.

Las cuatro consultas por hash realizadas a informes existentes de VirusTotal no devolvieron reportes y no se usaron como evidencia de atribución. No se subieron archivos, ejecutaron muestras ni consultaron servidores del atacante. [Detalle de comportamiento y fuentes](ANALISIS-TECNICO.md#modus-operandi-reportado-y-resultado-observado).

[Catálogo completo](CATALOGO-IOC.md) · [Actores candidatos](ACTORES-CANDIDATOS.md) · [TTPs y cadenas](TTP-Y-CADENAS.md) · [Volver al aviso](README.md)
