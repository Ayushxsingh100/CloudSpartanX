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
waits 0.7 seconds before a request. 10,098 requests, no wrong answer, no 5xx. Times in seconds.

| What | Requests | Middle | Slowest |
| --- | --- | --- | --- |
| List of resources or findings | 6,296 | 2.66 | 6.90 |
| One finding | 2,131 | 1.68 | 4.62 |
| Upload of a small scan | 601 | 2.00 | 5.59 |
| Start a check | 318 | 1.70 | 4.08 |
| Ask for a job | 336 | 1.83 | 4.55 |
| Register a fix | 126 | 1.70 | 4.28 |
| Approve a fix | 126 | 1.84 | 4.54 |

This is slow for a person who waits: almost every request waits about 1.7 seconds for its turn.
The one API process is the limit, about 17 requests a second with this data. It was not made faster
today. Not measured: several API processes, and a database on another computer.
