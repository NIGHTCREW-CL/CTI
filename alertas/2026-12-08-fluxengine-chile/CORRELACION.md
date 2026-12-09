# Identificación del malware FluxEngine y contraste con el actor TA2725

**NIGHT CREW · 08-12-2026 · Revisión 1.2.1**

**Dictamen de NIGHT CREW:** identificamos el **malware FluxEngine con alta confianza** en la cadena judicial investigada. **TA2725 es el actor de referencia en la inteligencia pública**, pero el operador de la operación local permanece sin atribución nominal. La relación de toda la línea Documento Compartido con el mismo operador es **presunta, con confianza media**. Este es nuestro juicio sobre la evidencia revisada.

La identificación del malware, la relación entre campañas y la identidad de quien las controla son conclusiones diferentes. El nombre TA2725 corresponde al actor; FluxEngine corresponde al malware. La confianza se asigna por cada afirmación.

## 1. Componentes coincidentes con el aviso oficial

Se compararon los SHA-256 de [CSIRT Nacional/ANCI, ACF26-01233](https://csirt.gob.cl/alertas/acf26-01233/) con los bytes del paquete primario local. El aviso del 10-11-2026 clasifica su actividad como **Mispadu/URSA**. Se encontraron estas coincidencias exactas:

| Componente | SHA-256 coincidente | Valor para la correlación |
| :--- | :--- | :--- |
| Intérprete AutoIt renombrado | `bdd2b7236a110b04c288380ad56e8d7909411da93eed2921301206de0cb0dda1` | Igualdad binaria de un intérprete legítimo reutilizable. No identifica el script que ejecuta. |
| `turbojpeg.dll` | `206d0de2fe74165879efc47a5bd0ed6dbb1379320f6531e03e77e1ab77de9b08` | Igualdad binaria de una biblioteca auxiliar; no exclusiva de un operador. |
| `WebView2Loader.dll` | `cd2f07e47e98e52472bd744912edc9e9e645b544f5e612e2f38f89b7acb1e064` | Igualdad binaria de otra biblioteca auxiliar; no acredita por sí sola un implante idéntico. |

**El script acompañante es distinto:** el aviso publica `595605e919de68ca64caf052da1f22c6c12ecc3583a178cb96a7d1fbae24ebb4`; el script local tiene SHA-256 `7a827d11c3603c1d48ee31b9f8eadc056c7fd71912bb3e16e6769abed9fe407b`. No se afirma igualdad de carga útil. La diferencia de hash tampoco prueba familias u operadores distintos: puede responder a variaciones de versión, configuración o empaquetado.

**Juicio:** coincidencia de componentes confirmada; posible reutilización de conjunto de herramientas. No confirma identidad de operación o actor ni autoriza a reclasificar el aviso oficial. Estos tres hashes auxiliares **no se incorporan como bloqueos universales** al CSV de IOC: compartirlos no convierte cada archivo en malware.

### Coincidencia estructural en la fase de recolección

Se verificaron los doce hashes adicionales contra los bytes primarios: cinco ZIP, tres VBS y cuatro SCT. Los cuatro SCT definen una URL de recolección con estos campos, en el mismo orden:

```text
dominio, pc, user, os, vm, lang, mf, md, bios, vmr, av
```

Ese esquema coincide con la URL publicada en el aviso oficial. En los SCT locales los destinos son `portal-unificado-sentencias[.]online/registrar.php` y `pjud-cl[.]lat/registrar.php`; en el aviso es `oficinajudicialvirtual[.]online/registrar.php`. Se compararon nombres de campos, orden y función, sin divulgar valores de usuarios o equipos. [L4; ACF26-01233]

**Juicio:** la combinación de tres componentes binariamente idénticos y un esquema de recolección coincidente sustenta una relación de herramientas y diseño de la cadena. Es más específica que compartir una temática o la ruta `registrar.php`. Sigue siendo compatible con herramientas reutilizadas por operadores distintos; no establece control común del C2. La presencia de una URL en código prueba su configuración, no una transferencia exitosa. [Doce artefactos verificados](HASHES-ARTEFACTOS.md).

## 2. Infraestructura y entrega

| Comparación | Coincidencia comprobada | Conclusión permitida | Lo que sigue abierto |
| :--- | :--- | :--- | :--- |
| Evidencia local ↔ [Raiku](https://raiku.cl/research/falso-cobro-tgr-azure-es) | FQDN exacto `pdf-0bb4bcb5.eastus2.cloudapp.azure[.]com`. | Nexo de distribución con la infraestructura publicada. | Control por el mismo operador y carga entregada en cada fecha. |
| Evidencia local ↔ [Kometa](https://www.kometa.cl/blog/falso-correo-pjud-estafa-ia-redireccion-google-search-ms) | Mecanismos compatibles de señuelo judicial y entrega mediante recursos remotos. | Coincidencia de TTP; útil para ordenar la cadena. | Identidad binaria o infraestructura de control común. |
| Mensajes de Documento Compartido ↔ envíos posteriores locales | Mismo host de entrega y patrón de señuelo. | Relación operativa de confianza media. | Instalación de FluxEngine en cada destinatario y automatización del envío. |

Compartir un proveedor, una IP de CDN, el idioma o una apariencia judicial tiene escaso valor identificativo por sí solo. La ruta `registrar.php` se considera junto con el esquema concreto de once campos y los componentes coincidentes. Los FQDN exactos pesan más que un proveedor compartido, pero tampoco identifican por sí solos al administrador.

Una línea adicional de cotizaciones comparte otro FQDN exacto con la lista de Raiku y un HELO documentado en su investigación. Se conserva como correlación de infraestructura: sin carga recuperada no se incorpora a FluxEngine ni se atribuye a TA2725. La línea de facturas no tiene un nexo técnico suficiente. Se omiten los datos de las organizaciones receptoras.

## 3. Atribución de actor: juicio propio y confianza

[Proofpoint](https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow) documenta que TA2725 utiliza FluxEngine. Valoramos esa referencia junto con el malware identificado, la infraestructura, el diseño de entrega y la correlación de componentes. El resultado es un **vínculo nominal de baja confianza**: ninguna de esas observaciones vincula de forma discriminante el control de esta operación con TA2725.

Las alternativas que aún encajan con la evidencia son:

- Una misma operación con distintas versiones, cargas o clasificaciones analíticas.
- Operadores distintos que reutilizan bibliotecas, un empaquetado o un servicio de distribución.
- Varias operaciones que comparten temática e infraestructura, sin un control común demostrado.

La identificación local de FluxEngine no resuelve la diferencia con la clasificación Mispadu/URSA del aviso oficial. Resolverla requiere comparar las cargas maliciosas y su configuración, no solo el intérprete y las DLL auxiliares. Tampoco el diseño de una pantalla de acceso prueba el C2 ni identifica a su administrador.

**Conclusiones sobre el malware, las campañas y el actor:**

| Aspecto analizado | Dictamen de NIGHT CREW | Confianza |
| :--- | :--- | :--- |
| Malware identificado en la cadena judicial | FluxEngine. | Alta en la identificación del malware. |
| Envíos posteriores desde el buzón comprometido | Actividad posterior vinculada al compromiso, con emisión autenticada demostrada. | Alta en el vínculo y la emisión; no identifica quién operaba la sesión. |
| Totalidad de Documento Compartido bajo el mismo operador | Relación operativa presunta por host, señuelo y distribución posterior. | Media. |
| Material local y aviso ACF26-01233 | Componentes compartidos y esquema de recolección coincidente. | Alta para esas coincidencias; identidad de operación no establecida. |
| TA2725 como autor de la operación local | Vínculo contextual; no asignamos autoría nominal. | Baja en el vínculo. |

No elevamos la confianza por acumular indicadores que proceden del mismo paquete o del mismo investigador. Tampoco interpretamos que Mispadu y FluxEngine aparezcan en el repertorio público de TA2725 como prueba de que cada muestra de esas familias le pertenece.

## 4. Distinción de ClickFix

En la cadena local se documenta apertura de archivo malicioso y ejecución de scripts: [T1204.002](https://attack.mitre.org/techniques/T1204/002/). No hay evidencia de la instrucción de copiar/pegar código que caracteriza ClickFix: [T1204.004](https://attack.mitre.org/techniques/T1204/004/).

No se adquirió un registro completo de todos los gestos del usuario; esto limita una afirmación absoluta sobre cualquier acción no observada, pero no cambia la clasificación de la secuencia que sí se reconstruyó. Esta distinción **no significa que FluxEngine o TA2725 nunca puedan aparecer en otra cadena con ClickFix**, ni atribuye otras campañas judiciales que empleen esa técnica.

## 5. Fundamento del límite de confianza nominal

| Evidencia adicional | Qué ayudaría a resolver |
| :--- | :--- |
| Comparación de payloads y configuración con muestras atribuidas por una fuente técnica a TA2725. | Si el vínculo excede bibliotecas e intérpretes de uso común. |
| Reutilización de C2 o de identificadores operativos discriminantes, con rol y fechas corroborados. | Si existe infraestructura de control común, frente a un servicio compartido o un indicador histórico. |
| Secuencias de entrega y control correlacionadas en el tiempo o confirmación técnica del emisor de la atribución. | Si las relaciones observadas pertenecen a una misma operación y justifican nombrar al operador. |

Esos nexos no están acreditados en el material revisado. Cuatro consultas por hash a informes existentes de VirusTotal, incluidas las muestras local y de referencia, no encontraron reportes; ese resultado no atribuye, exculpa ni clasifica como seguro ningún artefacto. No se subieron archivos, ejecutaron muestras ni consultaron servidores del atacante.

[Volver al aviso](README.md)
