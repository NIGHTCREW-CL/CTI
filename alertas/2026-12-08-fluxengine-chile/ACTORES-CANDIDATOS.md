# Actores candidatos y juicio de atribución

**NIGHT CREW · 09-12-2026 · Versión 1.6**

El estudio utiliza muestras extraídas de equipos controlados, artefactos y registros asociados, contrastados con fuentes públicas. Se omiten identidades y detalles de los entornos de origen.

**Resultado:** la nueva correlación refuerza la relación histórica entre el phishing judicial chileno y la infraestructura `painelst[.]com`. No identifica de forma suficiente a su operador nominal. **TA2725 continúa siendo la referencia pública más directa para FluxEngine**. **Malteiro es un candidato relevante para el ecosistema Mispadu/URSA**; **Augmented Marauder / Water Saci** es una alternativa por su cadena bancaria y propagación por correo. Ninguno obtiene confianza media o alta como autor del conjunto de muestras analizadas mediante las fuentes revisadas.

La confianza alta en un malware, una coincidencia de infraestructura o la atribución de otro incidente no se transfiere automáticamente al nombre del actor. No se declara que estos nombres sean alias entre sí ni que representen necesariamente organizaciones independientes: son conjuntos de actividad definidos por fuentes distintas.

## Comparación de candidatos

| Candidato | Evidencia pública relevante | Relación concreta con este material | Juicio de NIGHT CREW |
| :--- | :--- | :--- | :--- |
| **TA2725** | Proofpoint incluye FluxEngine, Mispadu/Ursa Loader y otras familias en su repertorio; describe motivación económica, señuelos legales y entrega georrestringida. | FluxEngine identificado en el material analizado; cadenas judiciales compatibles. La fuente de actor no ofrece hashes o configuración que identifiquen al operador de las campañas analizadas. | **Hipótesis nominal principal; confianza baja en autoría de las campañas analizadas.** Referencia directa actor–malware, no atribución de cada despliegue. [P1](FUENTES.md#p1) |
| **Malteiro — G1026** | MITRE documenta operación y distribución de Mispadu mediante MaaS. ANCI clasifica sus avisos como Mispadu/URSA; Intellroom relaciona esa clasificación con el mismo dominio de panel. | ANCI ACF26-01178, Intellroom y el material analizado comparten el nombre exacto `remoto[.]painelst[.]com`. Es un puente técnico más específico que el señuelo o el uso de AutoIt. | **Candidato del ecosistema; confianza baja en autoría de las campañas analizadas.** No se acredita que el proveedor MaaS, un cliente o un distribuidor sea quien controla este despliegue. [M1](FUENTES.md#m1), [A1](FUENTES.md#a1), [I1](FUENTES.md#i1) |
| **Augmented Marauder / Water Saci** | BlueVoyant atribuye con alta confianza su operación a partir de Casbaneiro/Metamorfo. Describe Horabot, Outlook y ramas por correo, WhatsApp y ClickFix. | Coinciden señuelo judicial, scripts, AutoIt y reutilización del correo de la víctima. El material analizado no demuestra el mismo payload Casbaneiro ni su configuración característica. | **Alternativa conductual; confianza baja en autoría de las campañas analizadas.** La ausencia de ClickFix no lo excluye: también usa correo. La alta confianza de BlueVoyant corresponde a su investigación. [B1](FUENTES.md#b1) |
| **TA558** | Campañas de RAT y phishing dirigidas a América Latina documentadas por Positive Technologies. | Coincidencias generales de región, correo y scripts; sin nexo específico demostrado con el panel o los artefactos analizados. | **Candidato secundario sin soporte discriminante.** No mejora la atribución frente a los anteriores. [Investigación de Positive Technologies](https://global.ptsecurity.com/en/research/pt-esc-threat-intelligence/steganoamor-campaign-ta558-mass-attacking-companies-and-public-institutions-all-around-the-world/) |

**Motivación:** el contexto de TA2725, Malteiro y las cadenas Casbaneiro es económico: acceso bancario, credenciales y monetización de cuentas o del acceso. Para el conjunto de muestras analizadas se confirma compromiso y distribución posterior; no se acredita un retiro bancario, venta de información o explotación efectiva de una cuenta financiera.

## Qué aporta Intellroom

La [investigación de Intellroom](https://github.com/intellroom/IoC/tree/6b275663138b2f50246002bf881b171553c479ef/Campaign/Phishing/PoderJudicial_Citacion_Mispadu) documenta en septiembre `pjud[.]online`, `remoto[.]painelst[.]com` y `painel[.]painelst[.]com`. Añade `pdf-acess[.]online`, `kucoins-signin[.]com`, tres IP históricas y un ZIP identificado por hash. Los valores están incorporados al [catálogo](CATALOGO-IOC.md) con su procedencia.

Su clasificación de Mispadu se sustenta principalmente en rutas de entrega contrastadas con ANY.RUN y reportes públicos de sandbox. No es una comparación propia de código con las muestras de esta investigación. Sus observaciones de TLS y resolución respaldan una relación de infraestructura; compartir certificado o dirección no prueba el mismo servidor físico, exclusividad de una IP ni identidad del administrador.

Esto permite sostener con **alta confianza la coincidencia del nombre de infraestructura** entre fuentes y periodos. La continuidad del control por una misma persona o grupo sigue siendo una inferencia: no se hereda la atribución a Malteiro por encadenar «misma ruta → Mispadu → operador de Mispadu».

## Anclas que distinguen las hipótesis

| Conjunto técnico | Anclas documentadas | Estado en nuestra correlación |
| :--- | :--- | :--- |
| FluxEngine / FluxBanker según harperjohns | Registro `Software\FluxEngine\Desktop`, cargador `dhlib.dll` / `InitModule`, contenedor AES, configuración mediante API de Cloudflare, cliente TCP 9000/9002. | Coincidencias de familia y panel; las características de código y protocolos son reportadas públicamente, no todas demostradas en la muestra del conjunto analizado. [T2034978](FUENTES.md#t2034978), [T2034982](FUENTES.md#t2034982) |
| Mispadu/URSA de los avisos ANCI | Hashes publicados, distribución judicial y esquema de once campos de `registrar.php`. | Coincidencia exacta de tres componentes auxiliares, estructura de SCT y host del panel en el aviso de septiembre. No se declara equivalencia binaria con FluxEngine. [A1](FUENTES.md#a1), [A2](FUENTES.md#a2), [L4](FUENTES.md#l4) |
| Casbaneiro/Horabot de BlueVoyant | Carga Casbaneiro, contenedores `.ia`/`.at`, semilla `99521487` y exportación `B080723_N`. | No demostradas en el material analizado. Son discriminadores de comparación, **no IOC del conjunto de muestras analizadas** ni una solicitud de nueva adquisición. [B1](FUENTES.md#b1) |

El análisis ya realizado permite publicar la cadena y sus indicadores sin exigir pruebas nuevas en un tenant. Con la evidencia disponible, el resultado defendible es una relación técnica fuerte entre los avisos y la infraestructura, junto con hipótesis nominales delimitadas. La falta de un nombre con confianza alta no reduce la necesidad de contener un RAT bancario identificado.

[Catálogo completo](CATALOGO-IOC.md) · [TTPs y cadenas](TTP-Y-CADENAS.md) · [Correlación](CORRELACION.md) · [Volver al aviso](README.md)
