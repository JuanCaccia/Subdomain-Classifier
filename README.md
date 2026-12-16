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

### 2. Pipelines Unix vía `stdin`

Tanto `classify` como `stats` aceptan datos por `stdin` (cuando se omite `-i` o se pasa `-i -`):

```bash
cat subdomains.txt | classifier classify --format jsonl | classifier stats
```

Integración con herramientas de reconocimiento externas (entradas enriquecidas en JSONL con señales pasivas opcionales):

```bash
cat httpx_results.jsonl | classifier classify --input-format jsonl --format jsonl > classified.jsonl
classifier stats -i classified.jsonl
```

Campos opcionales soportados en entradas JSON / JSONL / CSV (nunca se sobrescriben y se preservan en `input_signals`):
- `hostname` (o `host`, `subdomain`, `domain`, `fqdn`)
- `cname` / `cnames`
- `http_status` / `status_code`
- `http_title` / `title`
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
├── dictionaries/                   # Datos semánticos externos a la lógica
│   ├── categories.json             # Catálogo extensible de categorías (kind: functional|environment|scope|modifier|fallback)
│   ├── curated_overrides.json      # Curación manual y resolución de solapamientos
│   ├── ambiguous_terms.json        # Términos cortos/polisémicos que activan revisión manual
│   ├── enrichment_rules.json       # Reglas declarativas para CNAME, HTTP title, tecnologías y endpoints
│   ├── compiled/                   # Diccionarios generados desde r2qa/subdomain-research
│   └── custom/                     # (Opcional) Diccionarios propios del usuario
├── tools/
│   └── import_subdomain_research.py # Importador offline reproducible para los CSVs de subdomain-research
├── src/subdomain_classifier/
│   ├── models.py                   # Modelos tipados
│   ├── input.py                    # Lectura (TXT/JSON/JSONL/CSV/stdin), validación y deduplicación
│   ├── dictionaries.py             # Carga, índice hash O(1) y validación
│   ├── tokenizer.py                # Tokenización (., -, _, números/versiones y split conservador)
│   ├── classifier.py               # Motor determinista de 4 capas
│   ├── scoring.py                  # Confianza heurística y `requires_review`
│   ├── output.py                   # Serialización JSON, JSONL y CSV
│   ├── stats.py                    # Estadísticas agregadas
│   └── cli.py                      # Interfaz CLI
└── tests/                          # Suite de pruebas unitarias e integración
```

---

## Extensión de categorías y diccionarios sin modificar el código

1. Agregar la nueva categoría en `dictionaries/categories.json`:
   ```json
   "iot_telemetry": {
     "kind": "functional",
     "description": "Brokers MQTT y endpoints de telemetría IoT."
   }
   ```
2. Crear un archivo JSON dentro de `dictionaries/custom/` (por ejemplo `dictionaries/custom/iot.json`):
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
  --output dictionaries/compiled
classifier dictionaries validate
```

---

## Pruebas

```bash
python3 -m unittest discover -s tests -v
```
