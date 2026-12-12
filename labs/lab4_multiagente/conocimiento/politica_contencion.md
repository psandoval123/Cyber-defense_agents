# Política: aislamiento y rollback

El aislamiento requiere un caso con evidencia referenciada, objetivo interno,
confianza suficiente y aprobación explícita. El ejecutor debe restringir los
objetivos a una lista permitida y no aceptar comandos del LLM. Después de aplicar,
debe verificar el estado. Toda acción debe ser idempotente y contar con rollback
que restaure y verifique la conectividad simulada.
