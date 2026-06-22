# OSPF Fight-Back Attack Script

Script en Python/Scapy que implementa un ataque *fight-back* reactivo contra OSPFv2, estableciendo una adyacencia falsa con un router víctima y suplantando su Router LSA con números de secuencia crecientes.

## Requisitos

\`\`\`bash
pip install scapy
\`\`\`

- Python 3.8+
- Permisos de superusuario (root/Administrador) para sniffing y envío de paquetes raw
- Interfaz de red conectada al mismo segmento broadcast que el router víctima

## Configuración

Antes de ejecutar, completa las variables en la cabecera del script:

\`\`\`python
ATTACKER_IP = ""          # IP del atacante en el segmento OSPF
ATTACKER_RID = ""         # Router ID que usará el atacante
TARGET_IP = ""            # IP del router víctima
TARGET_RID = ""           # Router ID del router víctima
INTERFACE = "Ethernet 4"  # Interfaz de red a utilizar
\`\`\`

`AREA`, `FAKE_NET_1` y `HELLO_INTERVAL` tienen valores por defecto que pueden ajustarse según la topología.

## Funcionamiento

1. **Establecimiento de adyacencia**: envía un paquete Hello y una secuencia de DBD (Exstart → Exchange) para simular el proceso de sincronización OSPF con la víctima.
2. **Keepalive**: un hilo en segundo plano envía Hellos periódicos para mantener la adyacencia activa durante todo el ataque.
3. **Listener**: captura el tráfico OSPF de la víctima (HELLO, DBD, LSR, LSU, LSAck), filtra duplicados de captura (artefacto del bridge virtual) mediante hash MD5 + ventana temporal, y extrae el número de secuencia del Router LSA legítimo.
4. **Acuse de recibo**: responde con LSAck a cada LSU recibido, extrayendo únicamente las cabeceras de 20 bytes de cada LSA (RFC 2328 §A.4.1), evitando el error común de pasar objetos LSA completos a `OSPF_LSAck`.
5. **Ataque**: ofrece dos estrategias:
   - **Incremental**: envía LSAs suplantados con secuencia creciente a un ritmo fijo (`rate`), independientemente de la respuesta de la víctima.
   - **Reactivo (recomendado)**: monitoriza el número de secuencia del LSA legítimo y responde inmediatamente con uno superior, maximizando la velocidad de la oscilación fight-back.

## Ejecución

\`\`\`bash
sudo python3 ospf_fightback.py
\`\`\`

El script pedirá elegir la estrategia (1 o 2) tras establecer la adyacencia.

## Salida

- **Consola**: log en tiempo real de paquetes enviados/recibidos, estado de la adyacencia y estadísticas finales.
- **`ospf_fightback_reactions.csv`**: registro temporal de cada respuesta del ataque (timestamp, número de secuencia objetivo/atacante, tasa de paquetes/s) y un resumen estadístico al finalizar.

## Limitaciones conocidas

- Diseñado y probado para redes OSPF tipo broadcast con autenticación nula.
- El listener depende de un parser manual robusto (`OSPFParser`) como fallback si Scapy no decodifica correctamente `OSPF_Hdr`.
- Requiere que el atacante y la víctima compartan el mismo segmento de capa 2 (uso de direcciones multicast `224.0.0.5`).

## Advertencia

Script desarrollado exclusivamente con fines académicos en el contexto de un TFG sobre seguridad en OSPF, para uso en entornos de laboratorio aislados (GNS3). No debe ejecutarse contra infraestructura de producción sin autorización explícita.

## Archivos de topología

- Adjunto a ester repositorio puede encontrar topologías gns3 de prueba importables en GNS3.
- Para realizar esta importación, únicamente seleccione el archivo deseado tras hacer click en File > Import portable project