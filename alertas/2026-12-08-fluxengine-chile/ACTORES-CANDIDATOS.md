# Actores candidatos y dictamen de atribución

**NIGHT CREW · 09-12-2026 · Versión 1.8**

El estudio utiliza muestras extraídas de equipos controlados, artefactos y registros asociados, contrastados con fuentes públicas. Se omiten identidades y detalles de los entornos de origen.

**Dictamen: actor atribuido no establecido.** La confianza de atribución de las muestras es **baja para TA2725, Malteiro y Augmented Marauder / Water Saci**. Ninguno se presenta como responsable confirmado. La identificación de FluxEngine tiene confianza alta; la relación operativa con «Documento Compartido», confianza media. Son afirmaciones distintas.

## Campañas y operadores: límite de la correlación

El señuelo judicial es reutilizable. Los conjuntos FluxEngine, Mispadu/URSA, distribución Azure y Casbaneiro/Horabot se mantienen diferenciados según su evidencia. Un mismo actor puede usar varias cadenas y actores distintos pueden compartir una técnica. La similitud no demuestra que se haya buscado confundir investigadores. [Comparación de conjuntos y mecanismos](CAMPANAS-Y-VARIANTES.md).

## Matriz de atribución de las muestras

La columna de confianza siguiente corresponde exclusivamente a **quién opera las campañas representadas por las muestras analizadas**. No es la confianza que otro investigador asignó a una operación diferente.

| Candidato | Confianza para atribuir las muestras | Evidencia que respalda la hipótesis | Límite determinante | Fuentes |
| :--- | :--- | :--- | :--- | :--- |
| **TA2725** | **Baja** | Proofpoint incluye FluxEngine en su repertorio. Coinciden familia identificada, señuelos legales y contexto de entrega. | La relación pública actor–familia no identifica al operador de estas muestras. No se ha demostrado una configuración o infraestructura de control exclusiva que resuelva esa identidad. | [Proofpoint / P1](FUENTES.md#p1) |
| **Malteiro — G1026** | **Baja** | MITRE lo vincula con la operación y distribución de Mispadu. ANCI e Intellroom clasifican actividad judicial como Mispadu; el host `remoto[.]painelst[.]com` conecta esos informes con la investigación de FluxEngine. | La coincidencia de infraestructura y el ecosistema MaaS no distinguen proveedor, cliente o distribuidor. Tampoco demuestran equivalencia binaria Mispadu–FluxEngine. | [MITRE / M1](FUENTES.md#m1), [ANCI / A1](FUENTES.md#a1), [Intellroom / I1](FUENTES.md#i1) |
| **Augmented Marauder / Water Saci** | **Baja** | BlueVoyant documenta señuelos judiciales, AutoIt y propagación por Outlook en una operación Casbaneiro/Horabot. | En estas muestras no se han demostrado el payload Casbaneiro ni las anclas de implementación de aquel estudio: semilla `99521487` y exportación `B080723_N`. El parecido de cadena no identifica al actor. | [BlueVoyant / B1](FUENTES.md#b1) |

**TA558** se consideró como referencia de phishing y RAT en la región, pero las fuentes revisadas no aportan un nexo específico con el panel o los artefactos analizados. No se incluye entre las tres hipótesis principales. [Investigación de Positive Technologies](https://global.ptsecurity.com/en/research/pt-esc-threat-intelligence/steganoamor-campaign-ta558-mass-attacking-companies-and-public-institutions-all-around-the-world/).

## Qué atribuye cada fuente y a qué conjunto

| Fuente | Afirmación de la fuente | Aplicación en esta investigación |
| :--- | :--- | :--- |
| **Proofpoint** | TA2725 utiliza FluxEngine y otras familias bancarias. | Asociación pública actor–malware. No es una atribución de las muestras extraídas por NIGHT CREW. |
| **MITRE / SCILabs** | Malteiro opera y distribuye Mispadu mediante MaaS. | Contexto del ecosistema. MITRE cita SCILabs: ambos no se cuentan como dos corroboraciones independientes. |
| **BlueVoyant** | Atribuye **su operación Casbaneiro/Horabot** a Augmented Marauder / Water Saci con confianza alta. | Esa confianza pertenece al conjunto estudiado por BlueVoyant. La valoración de nuestras muestras sigue siendo **baja** para ese candidato. |
| **ANCI / Intellroom** | Clasifican su actividad judicial como Mispadu y documentan infraestructura. | Se conservan esa clasificación y sus observables; no se hereda una identidad de operador por la etiqueta de familia. |
| **harperjohns / ThreatFox** | Relaciona FluxEngine con un panel, cargadores y cliente. Señala que el paso nominal a TA2725 es por el nombre del malware. | Aporta evidencia de familia e infraestructura. No constituye una segunda atribución nominal independiente de Proofpoint. |

Fuentes: [P1](FUENTES.md#p1), [M1](FUENTES.md#m1), [B1](FUENTES.md#b1), [A1](FUENTES.md#a1), [I1](FUENTES.md#i1), [T2034971](FUENTES.md#t2034971).

## Base técnica del dictamen

| Observación | Qué permite sostener | Qué no resuelve |
| :--- | :--- | :--- |
| Muestras, registro FluxEngine, intérprete/script y persistencia | Identificación de **FluxEngine: alta**. | Identidad nominal del operador. |
| `remoto[.]painelst[.]com` en ANCI, Intellroom, ThreatFox y artefactos preservados | Coincidencia histórica de infraestructura documentada. | Control común e ininterrumpido por un actor concreto. |
| Tres componentes auxiliares idénticos y once campos de perfilador coincidentes con ANCI | Reutilización de componentes y diseño de entrega. | Exclusividad de herramientas o igualdad de todos los payloads. |
| Host exacto de Documento Compartido y registros de distribución asociados | **Relación operativa: media**. | La carga de cada entrega y el operador de cada campaña. |
| Apertura de archivos y scripts en la secuencia reconstruida | Ejecución de archivo malicioso; ClickFix no observado. | Excluir a Water Saci, que también mantiene ramas por correo. |

La motivación económica resulta del contexto de las familias y actores publicados. Los registros asociados documentan distribución por correo; no prueban un retiro bancario, venta de información o robo efectivo de una sesión.

## Criterio de confianza

**Alta** indica evidencia directa y convergente para la afirmación evaluada. **Media** indica una relación técnica sustentada con alternativas relevantes todavía abiertas. **Baja** indica una hipótesis compatible que la evidencia revisada no distingue suficientemente de otras explicaciones. Estos niveles no equivalen a severidad ni a porcentajes.

La atribución nominal necesitaría un vínculo discriminante entre estas muestras y el control de la operación: por ejemplo, configuración o implementación distintiva atribuida al actor, o evidencia verificable de administración de la infraestructura. En el material revisado ese vínculo no está demostrado. Esta es la razón del dictamen; no se presenta la ejecución de KQL en un tenant como requisito.

La confianza de un IOC —por ejemplo, que un dominio haya servido una carga— no es confianza de autoría. Los catorce registros de harperjohns pertenecen a la misma investigación y no se suman como catorce atribuciones independientes.

[Catálogo completo](CATALOGO-IOC.md) · [Correlación](CORRELACION.md) · [TTPs y cadenas](TTP-Y-CADENAS.md) · [Volver al aviso](README.md)
