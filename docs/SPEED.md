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
