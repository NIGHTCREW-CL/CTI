# Análisis de muestras y trazabilidad técnica

**NIGHT CREW · 09-12-2026 · Revisión 1.8**

## Alcance y procedencia

Esta investigación se basa en **muestras extraídas de equipos controlados**, artefactos preservados, mensajes analizados y registros técnicos asociados. Se correlacionan con publicaciones de ANCI/CSIRT Nacional, Intellroom, Kometa, Raiku, Proofpoint y harperjohns. Se generalizan los detalles de los entornos de origen y se omiten identidades, direcciones personales y datos institucionales.

La extracción y revisión del material no equivale a una detonación de malware. Durante esta revisión no se ejecutaron muestras ni se interactuó con servidores del atacante. Las observaciones de registros preservados, el comportamiento presente en código y los resultados publicados por terceros se identifican por separado.

## Campañas y operadores: límite de la correlación

El señuelo judicial es reutilizable. Los conjuntos FluxEngine, Mispadu/URSA, distribución Azure y Casbaneiro/Horabot se mantienen diferenciados según su evidencia. Un mismo actor puede usar varias cadenas y actores distintos pueden compartir una técnica. La similitud no demuestra que se haya buscado confundir investigadores. [Comparación de conjuntos y mecanismos](CAMPANAS-Y-VARIANTES.md).

## Identificación y cadena reconstruida

El conjunto analizado sustenta con alta confianza la identificación del **malware FluxEngine**. Se revisaron accesos directos, scripts, un intérprete AutoIt firmado y renombrado, artefactos de persistencia y la clave `Software\FluxEngine\Desktop`. La secuencia reconstruida comprende señuelo judicial, recurso WebDAV/ZIP, apertura de archivo y ejecución de scripts, persistencia y distribución por correo documentada en los registros asociados.

El intérprete AutoIt y las bibliotecas auxiliares son componentes reutilizables. Su coincidencia binaria con un aviso no demuestra por sí sola identidad de payload u operador. La comparación incluye hashes maliciosos, esquema del perfilador, destinos y función de cada etapa. [Correlación técnica](CORRELACION.md).

## Distribución y mensajes analizados

Los correos y registros técnicos asociados permiten documentar distribución por Outlook. El host de «Documento Compartido» coincide con la infraestructura publicada por Raiku; la relación del conjunto de esa línea con el mismo operador se mantiene como presunta, de confianza media. Recibir un mensaje o contactar un dominio no demuestra ejecución del implante.

Las vistas de correo son representaciones documentales de MIME analizados, con datos personales omitidos y enlaces inactivos. Se utilizan para ilustrar los señuelos y sus destinos, sin identificar entornos ni atribuir cada mensaje a la adquisición de una muestra concreta.

## Modus operandi reportado y alcance de las observaciones

| Comportamiento | Sustento |
| :--- | :--- |
| Ejecución y persistencia | Archivos y registros asociados a las muestras extraídas. |
| Distribución por correo | MIME y registros de envío analizados. No implica ejecución en cada receptor ni automatización ilimitada. |
| Control remoto y pantalla | Investigación pública de FluxEngine: panel, configuración y canales TCP 9000/9002. No se acredita una sesión de control a partir de una resolución aislada. |
| Cookies y credenciales | Comportamientos descritos en investigaciones de las campañas relacionadas; no se transfieren automáticamente a cada binario o entorno. |

La extracción efectiva de información, el robo de sesiones y el acceso a banca, ClaveÚnica, Microsoft, redes sociales o intranets **no se confirmaron ni se descartaron mediante el material revisado**. Son exposiciones potenciales para orientar la respuesta, no vulneraciones demostradas de esos servicios.

## Atribución

**Actor atribuido: no establecido.** La confianza de atribución de las muestras es **baja para TA2725, Malteiro y Augmented Marauder / Water Saci**. La identificación de FluxEngine permanece en **alta** y la relación operativa con Documento Compartido en **media**. [Matriz única: evidencia, límite y fuente por candidato](ACTORES-CANDIDATOS.md).

Las asociaciones actor–malware publicadas y las atribuciones de otras operaciones se mantienen con su alcance original. No se trasladan a estas muestras ni se confunden con confianza de un IOC.

## Integridad, indicadores y documentación

Los hashes de las muestras citadas se recalcularon contra los bytes preservados. El inventario ampliado distingue estos valores de hashes publicados por terceros, componentes reutilizables e indicadores adicionales no recalculados. Los doce artefactos de referencia son cinco ZIP, tres VBS y cuatro SCT; son identidades de archivos, no un recuento de infecciones.

Las cuatro consultas a informes existentes de VirusTotal no devolvieron reportes y no se utilizaron como prueba de atribución. No se subieron muestras a terceros. Los originales y registros completos permanecen bajo reserva.

[Catálogo de 162 observables](CATALOGO-IOC.md) · [Hashes de artefactos](HASHES-ARTEFACTOS.md) · [29 TTPs y cadenas](TTP-Y-CADENAS.md) · [Fuentes](FUENTES.md) · [Aviso ejecutivo](README.md)
