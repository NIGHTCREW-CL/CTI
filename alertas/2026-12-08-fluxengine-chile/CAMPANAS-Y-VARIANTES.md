# Mismo señuelo judicial: campañas, variantes y límites de correlación

**NIGHT CREW · 09-12-2026 · Versión 1.8**

**«Poder Judicial» describe el señuelo, no identifica al actor ni una campaña única.** Operadores distintos pueden reutilizar esa apariencia; un mismo operador también puede cambiar de técnica y de carga. La investigación distingue los conjuntos por archivos, configuración, infraestructura, periodo y comportamiento.

El análisis utiliza muestras extraídas de equipos controlados y registros asociados, contrastados con fuentes públicas. Las filas siguientes son **conjuntos de comparación**: no equivalen a un recuento demostrado de actores independientes.

## Comparación de conjuntos

| Conjunto y fuente | Cadena o mecanismo documentado | Malware y atribución | Relación que permite sostener |
| :--- | :--- | :--- | :--- |
| **Muestras judiciales de esta investigación** — L1/L4 | WebDAV y ZIP/LNK, scripts VBS/SCT, AutoIt renombrado y persistencia. ClickFix no observado en la secuencia reconstruida. | **FluxEngine: identificación alta. Actor no establecido.** | Artefactos y registros permiten reconstruir esta cadena. No se extiende la identificación a cada correo judicial recibido. |
| **Avisos judiciales ANCI e Intellroom** — A1/A2/I1 | Entrega judicial, enlaces y scripts; componentes AutoIt y perfilador. Cada publicación conserva su propia cadena. | **Mispadu/URSA según esas fuentes.** Malteiro es referencia del ecosistema Mispadu/MaaS, no autor demostrado de cada aviso. | Coinciden componentes, esquema de recolección y el nombre de panel `remoto[.]painelst[.]com`. No demuestra que Mispadu y FluxEngine sean el mismo binario o que toda la infraestructura tenga un controlador único. |
| **Distribución Azure: judicial, Documento Compartido, WeTransfer, TGR y AFC** — R1/K1 | Correos con enlaces o PDF, falsos visores y entrega ZIP/LNK reportada. Kometa documenta `search-ms:`/WebDAV en su análisis judicial. | **Raiku no identifica la familia ni el C2** de su conjunto de distribución. | Raiku agrupa 19 VM por características de distribución. Algunos FQDN coinciden exactamente con otras evidencias; esa relación no identifica la carga de cada entrega ni convierte todas las VM en FluxEngine. |
| **Casbaneiro/Horabot por correo** — B1 | Señuelo judicial en PDF, etapas de scripts y AutoIt; recolección de contactos y propagación por Outlook. | **Casbaneiro/Metamorfo y Horabot.** BlueVoyant atribuye **su operación** a Augmented Marauder / Water Saci. | Comparación externa por comportamiento. No se han demostrado en nuestras muestras su payload, semilla `99521487` o exportación `B080723_N`; no se integra como una rama confirmada de FluxEngine. |
| **Ramas ClickFix del ecosistema Casbaneiro/Horabot** — B1 y Kaspersky | Falso CAPTCHA o pretexto de verificación que induce a copiar, pegar y ejecutar código. | Las fuentes describen esa técnica dentro de su investigación de Horabot y del contexto de Water Saci. | Se compara el mecanismo de ejecución. La técnica no identifica por sí sola a un actor y no aparece en la cadena FluxEngine reconstruida aquí. |

Fuentes: [muestras y artefactos L1/L4](FUENTES.md#l1), [ANCI A1/A2](FUENTES.md#a1), [Intellroom I1](FUENTES.md#i1), [Raiku R1](FUENTES.md#r1), [Kometa K1](FUENTES.md#k1), [BlueVoyant B1](FUENTES.md#b1), [Kaspersky — Horabot](https://securelist.com/horabot-campaign/119033/).

## ClickFix y RAT bancario describen aspectos diferentes

**ClickFix es una técnica de ejecución mediante ingeniería social**: se induce a la persona a copiar y ejecutar código. **RAT bancario describe la función de una carga maliciosa**. Una campaña puede usar ClickFix para instalar un RAT bancario, y el mismo malware puede distribuirse también mediante un archivo. [MITRE T1204.004](https://attack.mitre.org/techniques/T1204/004/).

Por tanto, las categorías «actor ClickFix» y «actor RAT bancario» no bastan para separar operadores. BlueVoyant describe para Water Saci tanto ramas ClickFix como ramas por correo. La ausencia de ClickFix en las muestras analizadas permite describir su cadena, pero no excluir por sí sola a ese actor. [BlueVoyant](https://www.bluevoyant.com/blog/augmented-marauders-multi-pronged-casbaneiro-campaigns).

## Nexo técnico no equivale a fusión de campañas

| Evidencia de relación | Alcance que se conserva |
| :--- | :--- |
| Mismo texto, logotipo, idioma o pretexto judicial | Coincidencia de señuelo. No se unen campañas por esa razón. |
| Mismo proveedor o bibliotecas legítimas reutilizadas | Contexto de alojamiento o herramientas. No identifica control común. |
| FQDN exacto o componente malicioso idéntico | Relación concreta del observable, con su fecha y función. No se heredan automáticamente los demás nodos de los informes. |
| Configuración, payload, protocolo y secuencia convergentes | Base para valorar una relación operativa, revisando versiones, periodos y alternativas de reutilización. |

Si una publicación comparte un host con una segunda y esta comparte otro host con una tercera, se documentan **esos dos nexos**. Eso no demuestra que todos sus correos, cargas y operadores formen una sola campaña. Los [162 observables](CATALOGO-IOC.md) conservan su procedencia y alcance; no representan una red íntegramente atribuida a un actor.

Los IOC de Casbaneiro/Horabot usados como referencia pertenecen a la operación de su fuente. No se añaden a la lista de FluxEngine por compartir señuelo judicial. El [dictamen nominal](ACTORES-CANDIDATOS.md) mantiene confianza baja para TA2725, Malteiro y Water Saci respecto de las muestras analizadas.

## Sobre la hipótesis de confundir investigadores

La reutilización de señuelos y herramientas puede dificultar la atribución. **No se ha demostrado que las similitudes observadas se hayan creado deliberadamente para confundir investigadores**, ni coordinación entre los candidatos. También encajan reutilización comercial de kits, servicios de distribución compartidos o coincidencia de temas eficaces.

Las referencias a actores de un ecosistema brasileño en investigaciones externas se conservan con ese alcance. El idioma portugués, el mercado objetivo o un proveedor compartido no determinan la nacionalidad del operador de estas muestras.

[Aviso ejecutivo](README.md) · [Correlación técnica](CORRELACION.md) · [Actores candidatos](ACTORES-CANDIDATOS.md) · [TTPs y cadenas](TTP-Y-CADENAS.md)
