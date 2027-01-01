# Packages and their licences

Read from the packages themselves on 30 December 2026. CloudSpartanX is under the Apache License 2.0. Parts from other projects are named in [`NOTICE`](../NOTICE).

## API image (`requirements-api.lock`)

| Package | Version | Licence |
| --- | --- | --- |
| alembic | 1.20.1 | MIT |
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.9.0 | MIT |
| anyio | 4.16.0 | MIT |
| boto3 | 1.45.8 | Apache-2.0 |
| botocore | 1.45.8 | Apache-2.0 |
| cffi | 2.1.1 | MIT-0 |
| click | 8.5.1 | BSD-3-Clause |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| fastapi | 0.169.1 | MIT |
| h11 | 0.16.0 | MIT |
| idna | 3.22 | BSD-3-Clause |
| jmespath | 1.1.0 | MIT |
| mako | 1.4.3 | MIT |
| markupsafe | 3.0.4 | BSD-3-Clause |
| opentelemetry-api | 1.46.2 | Apache-2.0 |
| psycopg | 3.3.11 | LGPL-3.0-only |
| psycopg-binary | 3.3.11 | LGPL-3.0-only |
| psycopg-pool | 3.3.4 | LGPL-3.0-only |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic-core | 2.50.5 | MIT |
| pyjwt | 2.15.1 | MIT |
| python-dateutil | 4.0.0 | BSD-3-Clause |
| s3transfer | 0.19.5 | Apache-2.0 |
| setuptools | 84.2.1 | MIT |
| sqlalchemy | 2.1.10 | MIT |
| starlette | 1.11.2 | BSD-3-Clause |
| typing-extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| tzdata | 2026.6 | Apache-2.0 |
| urllib3 | 2.8.1 | MIT |
| uvicorn | 0.58.0 | BSD-3-Clause |

`psycopg` is under the LGPL. It is used unchanged as its own package, so the code of CloudSpartanX keeps its licence. Keep this in mind if you give the image to somebody else.

## Command line

The program itself needs only `boto3` (Apache-2.0) and the engine in this repository. The extra `fake` adds `moto` 5.2.7 (Apache-2.0) and its helpers: `requests` and `responses` (Apache-2.0), `werkzeug` (BSD-3-Clause), `xmltodict`, `py-partiql-parser`, `PyYAML` and `charset-normalizer` (MIT), `certifi` (MPL-2.0). The extra `mcp` adds `mcp` 2.4.1 (MIT).

## Website (`web/package-lock.json`)

| Package | Version | Licence |
| --- | --- | --- |
| @supabase/supabase-js | 2.121.0 | MIT |
| next | 16.5.3 | MIT |
| react | 19.3.1 | MIT |
| react-dom | 19.3.1 | MIT |
| @types/node | 22.20.8 | MIT |
| @types/react | 19.3.4 | MIT |
| @types/react-dom | 19.3.0 | MIT |
| typescript | 5.9.3 | Apache-2.0 |

The lock file holds 72 more packages: MIT, Apache-2.0, ISC, BSD-3-Clause and 0BSD. Two other cases: `caniuse-lite` (CC-BY-4.0, data), and the `sharp` picture library with `libvips` (LGPL-3.0-or-later), an optional part of Next.js. The site is exported as static files and does not deliver them.

## Only for development and training

`pytest`, `black` and `ruff` (MIT). The packages in `tools/dataset/requirements-train.txt` are only for a later model training and are not part of the product.

## Extra `export` (not in the API image)

| Package | Version | Licence |
| --- | --- | --- |
| pyarrow | 27.0.0 | Apache-2.0 |
