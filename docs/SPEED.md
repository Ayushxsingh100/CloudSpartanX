# Speed

Measured on 30 December 2026 with `python tools/speed.py --api` on a cloud computer with 4 cores (Intel Xeon, 2.1 GHz), Linux, Python 3.12, the Docker containers on the same computer. The resources are made up: 1 network, 1 security group, 7 servers and 1 database, again and again. One measurement each, in seconds.

| Step | 1,000 resources | 5,000 resources |
| --- | --- | --- |
| Make a snapshot file | 0.004 | 0.022 |
| Compare two snapshots | 0.001 | 0.006 |
| Build the dependency map | 0.004 | 0.038 |
| Impact of one resource | below 0.001 | 0.001 |
| Run one guard rule | below 0.001 | 0.001 |
| Upload to the API and save (with 100 and 500 findings) | 0.59 | 2.42 |
| List of resources, slowest of 20 readers at once | 0.29 | 0.35 |
| List of findings, slowest of 20 readers at once | 0.31 | 0.27 |
| Impact in the API, slowest of 20 readers at once | 0.51 | 1.91 |

Two things were repaired because of this test. Snapshots above 1 MB, about 2,500 resources, were refused, although the limit for resources is 20,000. A snapshot may now have 8 MB. The resources are now saved together and not one by one.

Not measured: the scan of a large real AWS account, where the answers of AWS decide the time, and more than 5,000 resources.

## Many people at once (Phase 27)

Measured on 1 January 2027 with `tools/load.py`: 50 people for 10 minutes against one API process
and 4 workers, PostgreSQL of `tools/local_db.py` (without `fsync`), everything on one Windows 11
computer with 16 logical processors. One project with 5,000 resources and 500 findings. Each person
waits 0.7 seconds before a request. 39,039 requests, no wrong answer, no 5xx. Times in seconds.

| What | Requests | Middle | Slowest |
| --- | --- | --- | --- |
| List of resources or findings | 23,808 | 0.029 | 0.393 |
| One finding | 8,161 | 0.018 | 0.156 |
| Upload of a small scan | 2,341 | 0.195 | 1.333 |
| Start a check | 1,216 | 0.019 | 0.373 |
| Ask for a job | 2,362 | 0.016 | 0.191 |
| Register a fix | 492 | 0.028 | 0.142 |
| Approve a fix | 492 | 0.031 | 0.107 |

The first run of the day gave middle times of 1.7 to 2.7 seconds and 10,098 requests, and on the
smaller computer of GitHub 7 requests got 503. Row level security checks every row it looks at,
and no index was in the order of a page, so each page of 50 checked and sorted all 5,000
resources (930 ms in the database, 16 ms with the index of migration `0013`). Not measured:
several API processes, and a database on another computer.
