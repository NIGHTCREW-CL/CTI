<div align="center">
<img src="assets/alerta.svg" width="100%" alt="NIGHT CREW. FluxEngine: phishing judicial en Chile, acceso remoto bancario y propagación por correo. Revisión 1.8." />
<p><a href="#cadena-de-ataque">Cadena</a> · <a href="#ttps-prioritarias">TTPs</a> · <a href="#ioc-prioritarios">IOC</a> · <a href="#recomendaciones">Recomendaciones</a> · <a href="#anexos-técnicos">Anexos</a></p>
</div>

# Phishing judicial en Chile

**Aviso ejecutivo · NIGHT CREW · Actualizado: 09-12-2026 · Versión: 1.8**

A partir de **muestras extraídas de equipos controlados**, NIGHT CREW identificó **FluxEngine** y reconstruyó una cadena de phishing judicial, ejecución de archivos y persistencia. El análisis de los artefactos y registros asociados documenta distribución por correo mediante Outlook. La correlación con «Documento Compartido» tiene **confianza media**. [Evidencia y dictamen](ANALISIS-TECNICO.md).

**Un mismo señuelo no implica una misma campaña.** Se distinguen las muestras FluxEngine, los avisos clasificados como Mispadu/URSA, la distribución Azure y las operaciones Casbaneiro/Horabot. ClickFix es una técnica; un RAT bancario es una carga, y ambos pueden coexistir. [Comparación de campañas y variantes](CAMPANAS-Y-VARIANTES.md).

## Perfil y dictamen de atribución

| Elemento | Evaluación |
| :--- | :--- |
| **Malware** | **FluxEngine**, RAT bancario. Identificación mediante muestras de **alta confianza**. |
| **Actor atribuido** | **No establecido.** La evidencia permite identificar el malware y relacionar infraestructura. |
| **Motivación y exposición** | Contexto económico: credenciales, acceso bancario y sesiones. Expone equipos Windows y correo personal o corporativo en Chile. |
| **Confianza de atribución** | **Baja** para **TA2725**, **Malteiro** y **Augmented Marauder / Water Saci**. [Evidencia y valoración por candidato](ACTORES-CANDIDATOS.md). |

El control remoto y la captura de pantalla están descritos en la investigación pública de FluxEngine. Otros análisis de las campañas describen robo de cookies y credenciales. **La extracción de información y el robo de sesiones en los entornos analizados no se confirmaron ni se descartaron.** ClaveÚnica, banca, Microsoft e intranets representan exposición potencial, sin acceso efectivo acreditado.

## Cadena de ataque

<img src="assets/cadena.svg" width="100%" alt="Seis etapas: señuelo, entrega por WebDAV y ZIP/LNK, ejecución de scripts y AutoIt, persistencia, control remoto reportado y redistribución por Outlook. ClickFix no observado." />

La cadena reconstruida corresponde a **ejecución de archivo malicioso**. El mecanismo C2 procede de fuentes públicas; la distribución por correo está documentada en los registros asociados al material analizado. [Reconstrucción completa](TTP-Y-CADENAS.md).

## TTPs prioritarias

| Fase | ATT&CK | Evidencia |
| :--- | :--- | :--- |
| Phishing y apertura | **T1566.002 · T1204.002** | Correo con enlace y ejecución de archivo. |
| Scripts | **T1059.005** | VBS y Windows Script Host en la cadena. |
| Persistencia | **T1547.001** | Registro Run y acceso directo de inicio. |
| Carga y configuración C2 | **T1055.012 · T1102.001** | Hollowing en `attrib.exe` y API de Cloudflare, reportados públicamente. |
| Propagación interna | **T1534** | Envíos posteriores desde Outlook. |
| Cookies y credenciales | **T1539 · T1555** | Comportamiento publicado para campañas relacionadas; sin extracción de datos acreditada en el material analizado. |

[29 técnicas con fuente y alcance](TTP-Y-CADENAS.md) · [Matriz CSV](ttp.csv)

## IOC prioritarios

| Función | Indicador desarmado | Alcance |
| :--- | :--- | :--- |
| Entrega judicial | `portal-unificado-sentencias[.]lat` | Destino WebDAV preservado. |
| Documento Compartido | `pdf-0bb4bcb5.eastus2.cloudapp.azure[.]com` | Correos extraídos y lista pública de distribución. |
| Panel / carga | `remoto[.]painelst[.]com` | Reportado públicamente; resolución preservada en los artefactos. |
| C2 histórico | `72[.]167[.]150[.]114:9000` · `:9002` | Control y pantalla reportados; sin conexión C2 demostrada en el material analizado. |
| Host | `HKCU\Software\FluxEngine\Desktop` | Correlacionar con AutoIt renombrado, script y persistencia. |

**[162 indicadores y observables](CATALOGO-IOC.md)** · **[CSV completo](catalogo-indicadores.csv)** · **[Hashes de muestras](HASHES-ARTEFACTOS.md)**

Los valores son históricos. Priorizar FQDN y comportamiento; las IP pueden reasignarse. El catálogo distingue cargas, componentes legítimos, patrones y candidatos: **no es una lista de bloqueo automático**.

## Recomendaciones

1. **Contener:** aislar el equipo con ejecución confirmada y preservar correo, procesos, registro y red.
2. **Proteger cuentas:** desde un equipo confiable, revocar sesiones, revisar accesos y cambiar credenciales expuestas según el servicio.
3. **Frenar la distribución:** revisar envíos, reglas, reenvíos y delegaciones; avisar a destinatarios mediante un canal confiable.
4. **Buscar y recuperar:** correlacionar IOC con la cadena de ejecución; erradicar o reconstruir el sistema y verificar que no reaparezca la actividad.

## Evidencia visual y correlación

<details>
<summary><strong>Ver campañas, variantes y nexos de investigación</strong></summary>

<img src="assets/correlacion.svg" width="100%" alt="Conjuntos de comparación: FluxEngine, avisos Mispadu/URSA, distribución Azure y Casbaneiro/Horabot. Un señuelo compartido no establece actor común; ClickFix y RAT bancario pueden coexistir." />

Se documentan los nexos exactos sin fusionar todas las campañas. La atribución de BlueVoyant a Water Saci corresponde a su operación Casbaneiro/Horabot; no se traslada a estas muestras. [Comparación](CAMPANAS-Y-VARIANTES.md) · [Nexos técnicos](CORRELACION.md).

</details>

<details>
<summary><strong>Ver correos saneados y panel de referencia</strong></summary>

**Señuelo judicial.** Representación documental de un MIME analizado, con datos personales omitidos y enlaces inactivos.

<img src="assets/correo-judicial.png" width="100%" alt="Correo judicial representado desde un MIME, sin destinatario ni datos personales y con enlaces inactivos." />

**Documento Compartido.** Representación del MIME con dominio de entrega desarmado. No contiene identidades de terceros.

<img src="assets/correo-documento.png" width="100%" alt="Correo Documento Compartido saneado, con host de entrega visible y sin datos personales." />

**Panel de referencia.** Captura preservada, sin credenciales ni URL visible. La asociación del host con el panel procede de la investigación pública; la imagen aislada no identifica al operador.

<img src="assets/panel-acceso-referencia.jpg" width="651" alt="Pantalla de acceso preservada, sin credenciales ni datos personales. No demuestra por sí sola la asociación con un servidor." />

</details>

## Anexos técnicos

[Campañas y variantes](CAMPANAS-Y-VARIANTES.md) · [Análisis y evidencias](ANALISIS-TECNICO.md) · [Correlación](CORRELACION.md) · [Actores candidatos](ACTORES-CANDIDATOS.md) · [Catálogo IOC](CATALOGO-IOC.md) · [TTPs y cadenas](TTP-Y-CADENAS.md) · [Fuentes](FUENTES.md) · [KQL](deteccion.kql)

**NIGHT CREW · Disciplina, rigor e integridad.** Investigación independiente basada en muestras extraídas de equipos controlados y fuentes públicas revisadas al 09-12-2026. Se omiten datos personales y detalles de los entornos de origen.

[Todas las alertas](../README.md) · [CTI](../../README.md)
