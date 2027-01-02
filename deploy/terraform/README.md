# The platform on AWS, as Terraform code

The network, Kubernetes, the database with backup, the places for secrets, the logs and the rights
for the product on AWS. The files of `deploy/kubernetes` say what runs in the cluster.

**Nothing in the product runs this code, and it was never planned or applied.** It is checked with
`terraform fmt` and `terraform validate` only. Applying it costs money, and that is your step.
You name two things: `owner` (who answers for it) and, if you want to reach the cluster from
outside, `admin_cidrs`.

## Our own checks of it

```
python tools/platform_review.py
```

It runs `cloudspartanx check` and the guardian over this code. Nothing in the result is a pass of
the whole code: much of it has no rule in the product. Every such line stands in
[`../terraform.review.json`](../terraform.review.json) with the reason. A new line, or a listed one
that no longer happens, makes it fail.

Repaired because the guardian found it: the database and the nodes had no `Owner` tag.

## Cost of one month

From the prices saved in the product for `ap-south-1`, dated 2026-12-29, 730 hours, in US dollars.

| Part | test | production |
| --- | --- | --- |
| 2 Kubernetes nodes, t3.medium | 65.41 | 65.41 |
| 2 node disks, 40 GB gp3 | 7.30 | 7.30 |
| 1 NAT gateway | 40.88 | 40.88 |
| 1 public address (the NAT gateway) | 3.65 | 3.65 |
| Database db.t4g.small | 30.66 | 61.32 |
| Database storage, 20 GB gp3 | 2.62 | 5.24 |
| **Sum of these parts** | **150.51** | **183.79** |

**The real bill is higher.** Not in the sum: the EKS cluster itself (no saved price, and it is a
large part), traffic and the NAT gateway's charge per GB, backups beyond the free amount, growth of
the database storage, a third node, logs, KMS keys, secrets, image storage, a load balancer, taxes,
support plans, discounts and free tier.

`cloudspartanx cost --code deploy/terraform` gives a smaller number: it prices for `us-east-1`
and knows only a few kinds of resources, and names the others as not priced.
