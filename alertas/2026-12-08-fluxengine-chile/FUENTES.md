# Registro de fuentes y dependencias

**Consulta y consolidación: 09-12-2026.** Los enlaces apuntan a informes públicos o referencias saneadas. No se consultaron servidores del atacante.

## Método y límites

Se contrastaron indicadores literales, roles de infraestructura, hashes y comportamientos. La revisión de fuentes públicas se suma al análisis de muestras extraídas de equipos controlados y de sus artefactos asociados. No se ejecutaron muestras, subieron archivos a terceros ni se probaron credenciales. La lectura de una fuente es distinta de reproducir su experimento.

El repositorio de Intellroom se cita en la revisión `6b275663138b2f50246002bf881b171553c479ef`. Su ficha lleva fecha 14-09; la revisión de la carpeta es del 23-09. No se copian sus imágenes ni datos WHOIS personales. El enlace GitHub citado por harperjohns devolvió 404 al consultarlo: se usan sus registros públicos de ThreatFox, accesibles mediante el índice web. Las respuestas HTTP 200 de control de acceso no se contaron como informes recuperados.

Intellroom infiere Mispadu principalmente por rutas de backend y reporta capacidades de sandbox. Es una clasificación publicada por esa fuente; NIGHT CREW no la convierte en una verificación binaria propia. El aviso ANCI clasifica su material como Mispadu/URSA. El conjunto de artefactos extraídos identifica FluxEngine. Estas etiquetas no se declaran sinónimos.

## Registro

<a id="l1"></a>
### L1 · Muestras y artefactos de ejecución y persistencia

**Fecha:** noviembre 2026.

**Referencia:** material de investigación bajo reserva.

**Alcance:** Muestras extraídas de equipos controlados y registros técnicos asociados; identidades y entornos de origen omitidos.

<a id="l2"></a>
### L2 · Envíos posteriores y auditoría

**Fecha:** noviembre 2026.

**Referencia:** material de investigación bajo reserva.

**Alcance:** MIME y auditoría de envío correlacionados; no demuestra infección de receptores.

<a id="l3"></a>
### L3 · Documento Compartido entrante

**Fecha:** noviembre-diciembre 2026.

**Referencia:** material de investigación bajo reserva.

**Alcance:** Correo y seguimiento; recepción no equivale a ejecución.

<a id="l4"></a>
### L4 · Doce muestras ZIP/VBS/SCT

**Fecha:** noviembre 2026.

**Referencia:** [Doce muestras ZIP/VBS/SCT](HASHES-ARTEFACTOS.md).

**Alcance:** Doce hashes recalculados; cuatro SCT analizados estáticamente.

<a id="a1"></a>
### A1 · CSIRT Nacional/ANCI ACF26-01178

**Fecha:** 03-09-2026.

**Referencia:** [CSIRT Nacional/ANCI ACF26-01178](https://csirt.gob.cl/alertas/acf26-01178/).

**Alcance:** Clasifica como Mispadu; publica pjud.online y remoto.painelst.com.

<a id="a2"></a>
### A2 · CSIRT Nacional/ANCI ACF26-01233

**Fecha:** 10-11-2026.

**Referencia:** [CSIRT Nacional/ANCI ACF26-01233](https://csirt.gob.cl/alertas/acf26-01233/).

**Alcance:** Clasifica como Mispadu/URSA; contiene hashes auxiliares reutilizables.

<a id="i1"></a>
### I1 · Intellroom: ficha judicial

**Fecha:** 14-09-2026; revisión del repositorio 23-09-2026.

**Referencia:** [Intellroom: ficha judicial](https://github.com/intellroom/IoC/blob/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu/README.md).

**Alcance:** OSINT y reportes públicos de sandbox; no ejecución propia. Clasificación Mispadu basada principalmente en rutas.

<a id="i2"></a>
### I2 · Intellroom: indicadores

**Fecha:** 14-09-2026.

**Referencia:** [Intellroom: indicadores](https://github.com/intellroom/IoC/blob/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu/iocs.txt).

**Alcance:** Incluye distinción entre dominios, IP compartidas y contexto.

<a id="i3"></a>
### I3 · Intellroom: evidencia técnica

**Fecha:** 14-09-2026.

**Referencia:** [Intellroom: evidencia técnica](https://github.com/intellroom/IoC/blob/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu/03_evidencia_tecnica.txt).

**Alcance:** Observaciones DNS/TLS y sandbox de la fuente; aquí no se repiten sus consultas al atacante.

<a id="r1"></a>
### R1 · Raiku: TGR y distribución Azure

**Fecha:** 11-11-2026; datos 13-11-2026.

**Referencia:** [Raiku: TGR y distribución Azure](https://raiku.cl/research/falso-cobro-tgr-azure-es).

**Alcance:** 19 VM; no identifica familia ni C2. Su confianza sobre el conjunto no prueba que todas sirvan FluxEngine.

<a id="k1"></a>
### K1 · Kometa Labs: phishing judicial

**Fecha:** 25-10-2026.

**Referencia:** [Kometa Labs: phishing judicial](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms).

**Alcance:** search-ms/WebDAV, señuelo y cookies descritos en su investigación.

<a id="p1"></a>
### P1 · Proofpoint: TA2725

**Fecha:** 12-11-2026.

**Referencia:** [Proofpoint: TA2725](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow).

**Alcance:** Nombra FluxEngine en el repertorio de TA2725; no publica un vínculo directo con esta actividad representada por las muestras.

<a id="m1"></a>
### M1 · MITRE: Malteiro G1026

**Fecha:** Consultado 09-12-2026.

**Referencia:** [MITRE: Malteiro G1026](https://attack.mitre.org/groups/G1026/).

**Alcance:** Opera/distribuye Mispadu bajo MaaS. Se apoya en SCILabs; no es corroboración independiente de ese estudio.

<a id="b1"></a>
### B1 · BlueVoyant: Augmented Marauder / Water Saci

**Fecha:** 31-03-2026.

**Referencia:** [BlueVoyant: Augmented Marauder / Water Saci](https://www.bluevoyant.com/blog/augmented-marauders-multi-pronged-casbaneiro-campaigns).

**Alcance:** Su atribución alta se apoya en Casbaneiro/Metamorfo; contempla correo, WhatsApp y ClickFix.

<a id="u1"></a>
### U1 · Indicadores adicionales aportados para esta revisión

**Fecha:** Recibidos 09-12-2026.

**Referencia:** material de investigación bajo reserva.

**Alcance:** No constan todos en ACF26-01178. Se conserva el origen aportado sin adjudicarlos a ANCI.

<a id="t2034971"></a>
### T2034971 · ThreatFox 2034971 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034971 / harperjohns](https://threatfox.abuse.ch/ioc/2034971/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034972"></a>
### T2034972 · ThreatFox 2034972 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034972 / harperjohns](https://threatfox.abuse.ch/ioc/2034972/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034973"></a>
### T2034973 · ThreatFox 2034973 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034973 / harperjohns](https://threatfox.abuse.ch/ioc/2034973/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034974"></a>
### T2034974 · ThreatFox 2034974 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034974 / harperjohns](https://threatfox.abuse.ch/ioc/2034974/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034975"></a>
### T2034975 · ThreatFox 2034975 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034975 / harperjohns](https://threatfox.abuse.ch/ioc/2034975/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034976"></a>
### T2034976 · ThreatFox 2034976 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034976 / harperjohns](https://threatfox.abuse.ch/ioc/2034976/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034977"></a>
### T2034977 · ThreatFox 2034977 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034977 / harperjohns](https://threatfox.abuse.ch/ioc/2034977/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034978"></a>
### T2034978 · ThreatFox 2034978 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034978 / harperjohns](https://threatfox.abuse.ch/ioc/2034978/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034979"></a>
### T2034979 · ThreatFox 2034979 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034979 / harperjohns](https://threatfox.abuse.ch/ioc/2034979/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034980"></a>
### T2034980 · ThreatFox 2034980 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034980 / harperjohns](https://threatfox.abuse.ch/ioc/2034980/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034981"></a>
### T2034981 · ThreatFox 2034981 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034981 / harperjohns](https://threatfox.abuse.ch/ioc/2034981/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034982"></a>
### T2034982 · ThreatFox 2034982 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034982 / harperjohns](https://threatfox.abuse.ch/ioc/2034982/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034983"></a>
### T2034983 · ThreatFox 2034983 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034983 / harperjohns](https://threatfox.abuse.ch/ioc/2034983/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

<a id="t2034984"></a>
### T2034984 · ThreatFox 2034984 / harperjohns

**Fecha:** 19-11-2026.

**Referencia:** [ThreatFox 2034984 / harperjohns](https://threatfox.abuse.ch/ioc/2034984/).

**Alcance:** Una misma investigación; sus registros no son corroboraciones independientes. Lectura mediante índice web; acceso directo devuelve una página de control de acceso.

## Alcance de la confianza de atribución

La confianza de atribución de las muestras es **baja para TA2725, Malteiro y Augmented Marauder / Water Saci**; el actor atribuido permanece no establecido. La confianza alta que BlueVoyant publica se refiere a su conjunto Casbaneiro/Horabot. [Dictamen y matriz de evidencia](ACTORES-CANDIDATOS.md).

<a id="kas1"></a>
### KAS1 · Kaspersky / Securelist: cadena Horabot

**Consulta:** 09-12-2026.

**Referencia:** [How we uncovered a Horabot campaign and how you can detect this malware](https://securelist.com/horabot-campaign/119033/).

**Alcance:** investigación externa con falso CAPTCHA que induce a pegar y ejecutar un comando, etapas de scripts y carga bancaria. Se compara su mecanismo; no se incorpora como evidencia de ClickFix en las muestras FluxEngine ni como atribución nominal de estas. [Comparación de campañas](CAMPANAS-Y-VARIANTES.md).

## Evitar doble conteo

- Los catorce registros ThreatFox pertenecen al mismo investigador. Su relación nominal con TA2725 remite a Proofpoint.
- README, ficha, IOC y evidencia técnica de Intellroom son una investigación; sus referencias a ANY.RUN no constituyen una segunda atribución del operador.
- MITRE cita SCILabs al describir Malteiro. No se suman ambos como dos confirmaciones independientes.
- La cadena Kometa ↔ Raiku ↔ muestras y artefactos analizados relaciona infraestructura y entrega. La confianza de Raiku en su conjunto de VM no determina el malware de cada VM.
- Las coincidencias exactas de panel, artefactos y rutas tienen valor técnico; no se convierten automáticamente en control común durante todos los periodos.

[Catálogo](CATALOGO-IOC.md) · [Actores candidatos](ACTORES-CANDIDATOS.md) · [Volver al aviso](README.md)
