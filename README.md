# Subdomain Classifier (`classifier`)

Herramienta CLI independiente, determinista y **100% offline** para clasificar semánticamente subdominios obtenidos durante procesos de Bug Bounty y reconocimiento autorizado.

- **Sin operaciones de red**: no resuelve DNS, no realiza requests HTTP ni escanea objetivos.
- **Sin dependencias externas en runtime**: escrita en Python 3.10+ usando únicamente la biblioteca estándar.
- **Explicable y extensible**: conserva evidencias concretas, fuente exacta de cada coincidencia, reglas aplicadas, nivel de afirmación y tokens desconocidos.
- **Rápida**: procesa miles de subdominios por segundo (~8.000 hostnames/s en pruebas sintéticas).

---

## Instalación

```bash
cd /home/antigravity/subdomain-classifier
pip install -e .
```

También puede ejecutarse directamente como módulo sin instalación previa:

```bash
PYTHONPATH=src python3 -m subdomain_classifier --help
```

---

## Uso de la CLI

### 1. Clasificar subdominios (`classify`)

```bash
# Desde archivo TXT a JSON
classifier classify -i subdomains.txt -o classified.json

# Formato CSV hacia stdout
classifier classify -i subdomains.txt --format csv

# Formato JSONL (ideal para streaming y pipelines)
classifier classify -i subdomains.txt --format jsonl

# Filtrar solo hostnames sin clasificar o con tokens desconocidos
classifier classify -i subdomains.txt --show-unknown

# Filtrar solo hostnames marcados para revisión manual
classifier classify -i subdomains.txt --only-review

# Filtrar por una categoría concreta
classifier classify -i subdomains.txt --category monitoring

# Especificar dominio raíz explícito (repetible)
classifier classify -i subdomains.txt --base-domain corp.example.internal

# Guardar líneas inválidas rechazadas en un archivo separado (el archivo de entrada nunca se modifica)
classifier classify -i subdomains.txt -o classified.json --invalid-output invalid.json
```

### 2. Pipelines Unix y fusión multi-etapa de reconocimiento

Tanto `classify` como `stats` aceptan datos por `stdin` (cuando se omite `-i` o se pasa `-i -`):

```bash
cat subdomains.txt | classifier classify --format jsonl | classifier stats
```

Integración directa con pipelines de reconocimiento (`dnsx`, `httpx`, `naabu`, `katana`, `waybackurls`/`gau`, `ffuf`, `arjun`):

```bash
# Clasificar solo subdominios vivos (dnsx) enriquecidos con httpx, naabu, contenido y URLs históricas
classifier classify \
  -i 02_probe/dns.jsonl \
  -e 02_probe/http.jsonl \
  -e 03_ports/ports.jsonl \
  -e 06_content/ffuf_results.jsonl \
  -e 06_content/arjun_params.jsonl \
  --urls 04_crawl/katana.txt \
  --urls 05_history/all_urls.txt \
  -o classified.jsonl --format jsonl

classifier stats -i classified.jsonl
```

Notas de fusión multi-etapa:
- `-i` / `--input` puede repetirse para unir múltiples listas primarias por hostname.
- `-e` / `--enrich` y `--urls` adjuntan señales (`cname`, `http_status`, `http_title`, `tech`, `webserver`, `cdn_name`, `port`, `endpoints`) a los hostnames definidos por `-i`, evitando que subdominios muertos de URLs históricas contaminen el alcance vivo (pasá `--include-enrich-hosts` si también querés incluirlos).
- **Sanitización automática de endpoints**: descarta paths mayores a 120 caracteres, URLs incrustadas (`http://` dentro del path) y caracteres de payload/ruido (`%3C`, `%22`, `$`, `,`, `<`, `>`, etc.) habituales en volcados crudos de Wayback/gau.
- **SOAP/WSDL**: endpoints `.asmx`, `.wsdl`, `.svc`, `/soap`, `?wsdl` y `/xmlrpc` se clasifican automáticamente como `api`.
- **Triage de errores en `http_title`**: títulos que exponen errores de base de datos o ejecución (p. ej. `Login failed for user`, `SQL Server`, `Stack Trace`, `Server Error in '/' Application`, `Index of /`) generan evidencia `error_disclosure` y activan `requires_review: true` (`error_disclosure_in_title`) sin inferir nunca `vulnerability_confirmed`.
- En `httpx`, las tecnologías con versión (`"IIS:8.5"`, `"Harbor:2.10.0"`) se normalizan automáticamente para buscar contra los diccionarios de productos conservando el valor original en la evidencia.
- En `naabu`, los puertos de servicio conocidos (p. ej. `3306`, `5432`, `6379`, `9090`) asignan categoría y los puertos no estándar (`8080`, `8443`, `3000`, etc.) se anotan como evidencia contextual `non_standard_port_exposed`.
- En `ffuf_results.jsonl` (`url`) y `arjun_params.jsonl` (`value` + `domain`), el hostname y el path del endpoint se extraen automáticamente de forma offline.

Campos opcionales soportados en entradas JSON / JSONL / CSV (nunca se sobrescriben y se preservan en `input_signals`):
- `hostname` (o `host`, `subdomain`, `domain`, `fqdn`, o extraído desde `url`/`value`)
- `cname` / `cnames`
- `http_status` / `status_code` / `status` (códigos de texto DNS como `"NOERROR"` se preservan en `dns_status`)
- `http_title` / `title`
- `webserver`
- `cdn_name` / `cdn_type` / `cdn`
- `port` / `ports`
- `technologies` / `tech`
- `endpoints` / `paths`

### 3. Diccionarios (`dictionaries`)

```bash
# Listar diccionarios cargados y categorías registradas
classifier dictionaries list
classifier dictionaries list --format json

# Validar integridad de esquemas, regex y referencias de categorías
classifier dictionaries validate
classifier dictionaries validate --show-warnings
classifier dictionaries validate --format json
```

### 4. Estadísticas (`stats`)

```bash
classifier stats -i classified.json
classifier stats -i classified.jsonl --format json --top-unknown 30
```

El resumen separa explícitamente **hostnames únicos procesados** de **asignaciones totales de categoría** (dado que un mismo hostname puede tener múltiples categorías), e informa:
- Total de hostnames únicos procesados
- Total de asignaciones de categorías y distribución por categoría
- Hostnames con múltiples categorías
- Hostnames sin clasificar (`unknown`)
- Elementos que requieren revisión manual (`requires_review`)
- Distribución por nivel de afirmación (`assessment_level`)
- Tokens desconocidos más frecuentes

---

## Formato de salida JSON

Ejemplo para `dev-api.example.com`:

```json
{
  "hostname": "dev-api.example.com",
  "categories": [
    "api",
    "development"
  ],
  "tokens": [
    "dev",
    "api"
  ],
  "matched_terms": [
    "dev",
    "api"
  ],
  "evidence": [
    {
      "type": "dictionary_match",
      "value": "dev",
      "category": "development",
      "source": "environments.txt",
      "detail": "Development environment"
    },
    {
      "type": "dictionary_match",
      "value": "api",
      "category": "api",
      "source": "infra-roles.txt",
      "detail": "API endpoint"
    },
    {
      "type": "pattern_match",
      "value": "dev + api",
      "category": null,
      "source": "rule_engine",
      "rule": "environment_plus_role"
    }
  ],
  "rules_applied": [
    "environment_plus_role"
  ],
  "unknown_tokens": [],
  "confidence": 0.95,
  "assessment_level": "name_recognized",
  "requires_review": false
}
```

### Niveles de afirmación (`assessment_level`) y confianza heurística

`confidence` es una **puntuación heurística en `[0.0, 0.98]`**, no una probabilidad estadística. El campo `assessment_level` distingue explícitamente:
- `unclassified`: sin señales semánticas reconocidas (`unknown`).
- `name_recognized`: clasificación basada únicamente en tokens del nombre del subdominio.
- `product_identified`: coincidencia con un producto específico reconocido (p. ej. `grafana`, `jenkins`, `gitlab`) o CNAME de producto.
- `application_confirmed`: confirmación respaldada por señales pasivas externas (`http_title`, `technologies`, `endpoints`).
- `vulnerability_confirmed`: valor reservado en el vocabulario que **nunca** es inferido por este clasificador.

---

## Arquitectura

```text
subdomain-classifier/
├── tools/
│   └── import_subdomain_research.py    # Importador offline reproducible para los CSVs de subdomain-research
├── src/subdomain_classifier/
│   ├── dictionaries/                   # Datos semánticos empaquetados (importlib.resources)
│   │   ├── categories.json             # Catálogo extensible de categorías
│   │   ├── curated_overrides.json      # Curación manual, overrides y stacks (php, asp, aspnet, html5...)
│   │   ├── ambiguous_terms.json        # Términos cortos/polisémicos que activan revisión manual
│   │   ├── enrichment_rules.json       # Reglas para CNAME, HTTP title, errores, tech, webserver, CDN, puertos y endpoints
│   │   ├── compiled/                   # Diccionarios generados desde r2qa/subdomain-research
│   │   └── custom/                     # (Opcional) Diccionarios propios del usuario
│   ├── models.py                       # Modelos tipados
│   ├── input.py                        # Lectura (TXT/JSON/JSONL/CSV/URLs/stdin), sanitización y fusión multi-etapa
│   ├── dictionaries.py                 # Carga vía importlib.resources, índice hash O(1) y validación
│   ├── tokenizer.py                    # Tokenización (., -, _, números/versiones y split conservador)
│   ├── classifier.py                   # Motor determinista de 4 capas
│   ├── scoring.py                      # Confianza heurística y `requires_review`
│   ├── output.py                       # Serialización JSON, JSONL y CSV
│   ├── stats.py                        # Estadísticas agregadas
│   └── cli.py                          # Interfaz CLI
└── tests/                              # Suite de pruebas unitarias e integración
```

---

## Extensión de categorías y diccionarios sin modificar el código

Los diccionarios se empaquetan dentro del paquete Python y se cargan automáticamente vía `importlib.resources` (no requiere `--dictionaries` al instalar con `pip install .` o `pip install -e .`). Para extenderlos o sobreescribirlos externamente:

1. Agregar la nueva categoría en `src/subdomain_classifier/dictionaries/categories.json` (o en una copia propia apuntada con `--dictionaries` / `SUBDOMAIN_CLASSIFIER_DICTS`):
   ```json
   "iot_telemetry": {
     "kind": "functional",
     "description": "Brokers MQTT y endpoints de telemetría IoT."
   }
   ```
2. Crear un archivo JSON dentro de `src/subdomain_classifier/dictionaries/custom/` (por ejemplo `iot.json`):
   ```json
   {
     "schema_version": 1,
     "name": "custom_iot",
     "source": "custom/iot.json",
     "override": false,
     "entries": [
       {
         "term": "mqttbroker",
         "categories": ["iot_telemetry"],
         "semantic_role": "role",
         "description": "MQTT telemetry broker"
       }
     ]
   }
   ```
3. Validar con `classifier dictionaries validate` y usar normalmente (o apuntar a otro directorio con `--dictionaries /ruta/dicts` o la variable de entorno `SUBDOMAIN_CLASSIFIER_DICTS`).

### Regenerar diccionarios desde `r2qa/subdomain-research`

```bash
python3 tools/import_subdomain_research.py \
  --source /ruta/local/subdomain-research \
  --output src/subdomain_classifier/dictionaries/compiled
classifier dictionaries validate
```

---

## Pruebas

```bash
python3 -m unittest discover -s tests -v
```
