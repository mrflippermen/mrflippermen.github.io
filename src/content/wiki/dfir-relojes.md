---
title: "DFIR · Cómo ordenar eventos con relojes desfasados"
category: "Forensics"
description: "Distingue la hora del evento de la hora de ingesta y documenta la incertidumbre de una cronología en UTC."
---

Un servicio registra una operación a las 09:02:10 y su confirmación aparece a las 09:02:06 en otro equipo. Antes de invertir el orden de los eventos, comprueba qué mide cada reloj.

## Dos tiempos por registro

Conserva el valor original con su zona horaria. Crea campos separados para la hora normalizada en UTC y para la recepción en el colector. Una cola de procesamiento puede retrasar la recepción sin afectar al reloj de origen.

## Calibrar con un evento compartido

1. Busca un mismo identificador de transacción en ambas fuentes. Comprueba que ambas marcas describen la misma fase de la operación.
2. Compara varias transacciones al inicio y al final del intervalo. Si la diferencia cambia, documenta los tramos por separado.
3. Si el reloj A adelanta seis segundos respecto de la referencia, las 09:02:10 de A corresponden aproximadamente a las 09:02:04 de la referencia. Guarda la corrección en una columna nueva.

## Cuándo dejar el orden abierto

Con un margen de tres segundos, el primer evento podría haber ocurrido entre las 09:02:01 y las 09:02:07. La confirmación de las 09:02:06 cae dentro del intervalo. En el informe indica que los relojes por sí solos no resuelven el orden y busca una secuencia de aplicación que permita confirmarlo.
