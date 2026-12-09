# Correlación técnica y evaluación del vínculo con TA2725

**NIGHT CREW · 08-12-2026 · Revisión 1.1**

La pregunta es si los antecedentes públicos y la cadena local corresponden a una misma operación controlada por **TA2725**. **FluxEngine designa el malware identificado localmente.** Se evalúan por separado componente, infraestructura, operación y operador; una coincidencia en un nivel no confirma los siguientes.

## 1. Componentes coincidentes con el aviso oficial

Se compararon los SHA-256 de [CSIRT Nacional/ANCI, ACF26-01233](https://csirt.gob.cl/alertas/acf26-01233/) con los bytes del paquete primario local. El aviso del 10-11-2026 clasifica su actividad como **Mispadu/URSA**. Se encontraron estas coincidencias exactas:

| Componente | SHA-256 coincidente | Valor para la correlación |
| :--- | :--- | :--- |
| Intérprete AutoIt renombrado | `bdd2b7236a110b04c288380ad56e8d7909411da93eed2921301206de0cb0dda1` | Igualdad binaria de un intérprete legítimo reutilizable. No identifica el script que ejecuta. |
| `turbojpeg.dll` | `206d0de2fe74165879efc47a5bd0ed6dbb1379320f6531e03e77e1ab77de9b08` | Igualdad binaria de una biblioteca auxiliar; no exclusiva de un operador. |
| `WebView2Loader.dll` | `cd2f07e47e98e52472bd744912edc9e9e645b544f5e612e2f38f89b7acb1e064` | Igualdad binaria de otra biblioteca auxiliar; no acredita por sí sola un implante idéntico. |

**El script acompañante es distinto:** el aviso publica `595605e919de68ca64caf052da1f22c6c12ecc3583a178cb96a7d1fbae24ebb4`; el script local tiene SHA-256 `7a827d11c3603c1d48ee31b9f8eadc056c7fd71912bb3e16e6769abed9fe407b`. No se afirma igualdad de carga útil. La diferencia de hash tampoco prueba familias u operadores distintos: puede responder a variaciones de versión, configuración o empaquetado.

**Juicio:** coincidencia de componentes confirmada; posible reutilización de conjunto de herramientas. No confirma identidad de operación o actor ni autoriza a reclasificar el aviso oficial. Estos tres hashes auxiliares **no se incorporan como bloqueos universales** al CSV de IOC: compartirlos no convierte cada archivo en malware.

## 2. Infraestructura y entrega

| Comparación | Coincidencia comprobada | Conclusión permitida | Lo que sigue abierto |
| :--- | :--- | :--- | :--- |
| Evidencia local ↔ [Raiku](https://raiku.cl/research/falso-cobro-tgr-azure-es) | FQDN exacto `pdf-0bb4bcb5.eastus2.cloudapp.azure[.]com`. | Nexo de distribución con la infraestructura publicada. | Control por el mismo operador y carga entregada en cada fecha. |
| Evidencia local ↔ [Kometa](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms) | Mecanismos compatibles de señuelo judicial y entrega mediante recursos remotos. | Coincidencia de TTP; útil para ordenar la cadena. | Identidad binaria o infraestructura de control común. |
| Mensajes de Documento Compartido ↔ envíos posteriores locales | Mismo host de entrega y patrón de señuelo. | Relación operativa de confianza media. | Instalación de FluxEngine en cada destinatario y automatización del envío. |

Compartir un proveedor, una IP de CDN, el idioma o una apariencia judicial tiene escaso valor identificativo por sí solo. Una ruta genérica como `registrar.php` tampoco se usa como prueba de actor. Los FQDN exactos pesan más, pero pueden reutilizarse, compartirse o cambiar de control.

Una línea adicional de cotizaciones comparte otro FQDN exacto con la lista de Raiku y un HELO documentado en su investigación. Se conserva como correlación de infraestructura: sin carga recuperada no se incorpora a FluxEngine ni se atribuye a TA2725. La línea de facturas no tiene un nexo técnico suficiente. Se omiten los datos de las organizaciones receptoras.

## 3. Relación con TA2725

[Proofpoint](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow) documenta que TA2725 utiliza FluxEngine. Ese vínculo contextual es compatible con la hipótesis investigada, pero la fuente no atribuye nuestros artefactos o mensajes al actor.

Las alternativas que aún encajan con la evidencia son:

- Una misma operación con distintas versiones, cargas o clasificaciones analíticas.
- Operadores distintos que reutilizan bibliotecas, un empaquetado o un servicio de distribución.
- Varias operaciones que comparten temática e infraestructura, sin un control común demostrado.

La identificación local de FluxEngine no resuelve la diferencia con la clasificación Mispadu/URSA del aviso oficial. Resolverla requiere comparar las cargas maliciosas y su configuración, no solo el intérprete y las DLL auxiliares. Tampoco el diseño de una pantalla de acceso prueba el C2 ni identifica a su administrador.

**Veredicto de atribución:** TA2725 permanece como hipótesis compatible con el contexto público. **Mismo actor: no validado. Mismo conjunto de componentes en los tres archivos indicados: confirmado. Relación de distribución: documentada para el host exacto indicado.**

## 4. Distinción de ClickFix

En la cadena local se documenta apertura de archivo malicioso y ejecución de scripts: [T1204.002](https://attack.mitre.org/techniques/T1204/002/). No hay evidencia de la instrucción de copiar/pegar código que caracteriza ClickFix: [T1204.004](https://attack.mitre.org/techniques/T1204/004/).

No se adquirió un registro completo de todos los gestos del usuario; esto limita una afirmación absoluta sobre cualquier acción no observada, pero no cambia la clasificación de la secuencia que sí se reconstruyó. Esta distinción **no significa que FluxEngine o TA2725 nunca puedan aparecer en otra cadena con ClickFix**, ni atribuye otras campañas judiciales que empleen esa técnica.

## 5. Qué permitiría elevar la atribución

| Evidencia adicional | Qué ayudaría a resolver |
| :--- | :--- |
| Comparación de payloads y configuración con muestras atribuidas por una fuente técnica a TA2725. | Si el vínculo excede bibliotecas e intérpretes de uso común. |
| Reutilización de C2 o de identificadores operativos discriminantes, con rol y fechas corroborados. | Si existe infraestructura de control común, frente a un servicio compartido o un indicador histórico. |
| Secuencias de entrega y control correlacionadas en el tiempo o confirmación técnica del emisor de la atribución. | Si las relaciones observadas pertenecen a una misma operación y justifican nombrar al operador. |

Son vacíos de inteligencia, no pruebas ya obtenidas. No se ejecutaron nuevas muestras ni se consultó infraestructura del atacante para preparar esta revisión.

[Volver al aviso](README.md)
