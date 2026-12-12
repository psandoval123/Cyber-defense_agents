# Playbook: hunting de beaconing

Buscar conexiones repetidas desde un mismo host hacia un destino externo. Calcular
intervalos y coeficiente de variación. Un CV bajo indica periodicidad, pero no
prueba malicia: NTP en UDP/123 es un ejemplo benigno. Correlacionar el candidato
con DNS, contexto del host, servicio, volumen y eventos anteriores. HTTPS hacia un
destino persistente puede corresponder a T1071.001 (Web Protocols).
