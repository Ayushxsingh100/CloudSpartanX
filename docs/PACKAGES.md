# Packages and their licences

Read from the packages themselves on 2 January 2027. CloudSpartanX is under the Apache License 2.0. Parts from other projects are named in [`NOTICE`](../NOTICE): the engine comes from DAIL, and the guard rules in plain English are partly adapted from Ward by Vanshdeep Srivastava, used with the author's permission and not under the Apache License ([the files](../third_party/ward/README.md)).

## Known problems

Checked on 2 January 2027.

| What was checked | Found |
| --- | --- |
| `pip-audit` on `requirements-api.lock`, the packages of the API image | No known problem |
| `pip-audit` on the extras and on what the tests use | No known problem |
| `npm audit` on the website | No known problem |
| `pip-audit` on the installed folder of this computer | 6 problems (PYSEC-2026-...), all in the installer pip 25.0.1; the tool lists each twice |

The installer is not a part of the product, and no code of the product runs it. The API image is built on `python:3.12-slim` and carries the pip of that base image, so a scanner of the image can show the same entries. Update it with `python -m pip install --upgrade pip`. The engine needs no package at all.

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

## Command line and extras

The program itself needs only `boto3` (Apache-2.0) and `tzdata` on Windows (Apache-2.0), and the engine in this repository. The rest is only installed when you ask for it.

| Package | Version | Licence |
| --- | --- | --- |
| moto | 5.2.7 | Apache-2.0 |
| azure-identity | 1.27.1 | MIT |
| google-auth | 2.63.7 | Apache-2.0 |
| mcp | 2.4.1 | MIT |
| pyarrow | 27.0.0 | Apache-2.0 |

`moto` brings `requests` and `responses` (Apache-2.0), `werkzeug` (BSD-3-Clause), `xmltodict`, `py-partiql-parser`, `PyYAML` and `charset-normalizer` (MIT) and `certifi` (MPL-2.0). `pyarrow` is the extra `export`, which is not in the API image.

## Website (`web/package-lock.json`)

| Package | Version | Licence |
| --- | --- | --- |
| @supabase/supabase-js | 2.121.0 | MIT |
| next | 16.5.3 | MIT |
| react | 19.3.1 | MIT |
| react-dom | 19.3.1 | MIT |
| axe-core | 4.14.1 | MPL-2.0 |
| @types/node | 22.20.8 | MIT |
| @types/react | 19.3.4 | MIT |
| @types/react-dom | 19.3.0 | MIT |
| typescript | 5.9.3 | Apache-2.0 |

The lock file holds more packages: MIT, Apache-2.0, ISC, BSD-3-Clause and 0BSD. Two other cases: `caniuse-lite` (CC-BY-4.0, data), and the `sharp` picture library with `libvips` (LGPL-3.0-or-later), an optional part of Next.js. The site is exported as static files and does not deliver them.

## Only for tests, checks and training

Not in the product and not in the image.

| Package | Version | Licence |
| --- | --- | --- |
| pytest | 9.2.0 | MIT |
| httpx | 0.29.0 | BSD-3-Clause |
| playwright | 1.66.1 | Apache-2.0 |
| pixeltable-pgserver | 0.7.2 | Apache-2.0 |
| pip-audit | 2.10.1 | Apache-2.0 |
| black | 26.12.0 | MIT |
| ruff | 0.17.8 | MIT |

The packages in `tools/dataset/requirements-train.txt` are only for a later model training.
