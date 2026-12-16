---
title: "AppSec · Aislamiento de datos entre organizaciones"
category: "Web"
description: "Una matriz de permisos para revisar APIs multi-tenant, exportaciones y cachés con datos sintéticos."
---

En una aplicación compartida, el rol de contabilidad permite leer facturas. La organización determina **qué facturas**. Modela las dos dimensiones por separado.

## Matriz de aceptación

Prepara dos organizaciones ficticias, Norte y Sur, y una factura de ejemplo en cada una. Usa cuentas de prueba sin datos personales.

| Perfil de Norte | Vista de facturas | Exportación |
| --- | --- | --- |
| Contabilidad con permiso de exportar | Solo Norte | Solo Norte |
| Lectura sin permiso de exportar | Solo Norte | Denegada |
| Sin membresía vigente | Denegada | Denegada |

## Aplicar el mismo criterio en segundo plano

El servidor debe derivar la organización de una membresía verificada. Limita la consulta antes de calcular totales o paginar. Incluye el contexto de organización y permisos en la clave de caché o evita compartir respuestas privadas.

Si la exportación se procesa en una cola, vuelve a comprobar los permisos al generar el archivo y al entregarlo. Una membresía puede caducar entre ambos momentos.

## Evidencia de cierre

Registra la versión de la aplicación, el perfil simulado, el resultado esperado y el observado. Conserva los identificadores ficticios de los registros devueltos. Un recuento correcto puede ocultar que una fila pertenece a otra organización.
