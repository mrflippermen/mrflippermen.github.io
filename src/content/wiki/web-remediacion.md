---
title: "SSDLC · Validación de remediaciones en Azure DevOps"
category: "Web"
description: "Cómo conectar un hallazgo, una prueba de regresión y la versión desplegada antes de cerrar una incidencia de AppSec."
---

El equipo corrige un error de permisos y la compilación pasa. Queda una pregunta para quien revisa el cierre. ¿Qué versión estaba instalada cuando se comprobó el resultado?

## Del requisito a la prueba

Convierte el hallazgo en una condición observable. Por ejemplo, una persona sin permiso de exportación debe poder consultar su informe, pero no descargarlo. Prepara un caso autorizado y otro denegado. Si ambos fallan, la aplicación podría estar fuera de servicio.

## Evidencia en el elemento de trabajo

- **Cambio**. Vincula el pull request y el identificador del commit revisado.
- **Compilación**. Anota la ejecución que produjo el artefacto y el resultado de ambos casos de prueba.
- **Despliegue**. Registra el entorno, la versión instalada y la fecha de la verificación.
- **Decisión**. Identifica al responsable de la revisión y cualquier limitación pendiente.

## Criterio de cierre

Si la versión instalada difiere de la revisada, conserva el estado pendiente de verificación. Cuando coincidan y ambas pruebas produzcan el resultado esperado, conserva los casos en la suite de regresión. Adjunta resultados depurados sin tokens, datos de clientes ni capturas de sesiones reales.
