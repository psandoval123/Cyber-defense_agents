# Guías de estudio y presentación

Material didáctico de apoyo para estudiar y exponer el proyecto. Ábrelos en un
navegador (doble clic sobre el archivo `.html`).

| Archivo | Uso |
|---|---|
| `experiencia_interactiva.html` | Portal educativo tipo Prezi: mapa espacial, visita guiada, labs interactivos, métricas, retos y glosario. |
| `mapa_mental.html` | Mapa mental detallado con la analogía del edificio, tecnologías y glosario visible. |
| `mapa_mental_visual.html` | Mapa mental visual y minimalista, con glosario desplegable por categorías. |
| `guia_lab3.html` | Guía de estudio del Lab 3 (threat hunting con agente). |
| `guia_lab4.html` | Guía de estudio del Lab 4 (respuesta multiagente). |
| `presentacion_final.html` | Diapositivas del proyecto completo. |

## Cómo abrir la experiencia interactiva

Puedes abrir el HTML directamente, pero para una navegación idéntica en todos los
navegadores conviene servir la carpeta localmente:

```bash
# Ejecuta desde la raíz del repositorio.
python3 -m http.server 8765
open http://localhost:8765/docs/guias/experiencia_interactiva.html
```

La experiencia ofrece recorrido guiado y exploración libre. Cada laboratorio
incluye historia, flujo, resultados, inventario, ruta de ejecución y tres retos
con retroalimentación. El panel **Mi plan** ofrece rutas para nivel inicial,
práctico y evaluador; el progreso queda guardado en el navegador.

La ruta **Ejecutar** no lanza Docker desde el navegador: muestra comandos
copiables, requisitos, resultado esperado y un checklist. Esta separación evita
que una página web ejecute comandos locales sin autorización.

Usa las teclas `1`–`4` para entrar a un Lab, `O` para volver al mapa, `G` para
abrir el glosario y `F` para pantalla completa.

## Cómo usar la presentación

- Navega con las flechas `←` `→` o la barra espaciadora.
- `Home` va a la primera diapositiva; `End`, a la última.
- Para exportar a PDF: abre en el navegador y usa imprimir (`Cmd/Ctrl + P`),
  destino "Guardar como PDF", orientación horizontal.

Las cifras de las guías provienen de los `resultados.md` de cada laboratorio; no
sustituyen a la documentación técnica ni a las evidencias en `output/`.
