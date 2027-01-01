# Read Google Cloud

CloudSpartanX can read a Google Cloud project. It only reads. It has not been tried against a real
Google Cloud project: every test uses a local server that answers in the form of Google's
documentation.

## Set it up

1. Install the extra package: `pip install -e '.[gcp]'`.
2. Print the role and the steps: `cloudspartanx gcp connect template`. The role holds one
   permission for each read, and nothing else.
3. Somebody who may give roles runs the `gcloud` commands that the template prints: switch on the
   services, make the role, give it to who scans.
4. Sign in with `gcloud auth application-default login`. **A key file is not accepted.** A key
   file stays good until somebody deletes it.
5. Try each read: `cloudspartanx gcp connect check --project <id>`. Each read says `ok`,
   `refused`, `off` (the service is not switched on), `failed` or `not tried`.
6. Scan: `cloudspartanx scan --gcp --project <id> --snapshot-out gcp.json`.
   For several projects give `--project` several times and `--out FOLDER`.

To watch: `cloudspartanx watch --gcp --gcp-project <id> --data WATCH`. (`--project` of `watch`
means a project of the CloudSpartanX server, so the Google project has its own option.)

The exit code is 0 when everything was read and judged, 2 when something is unknown, and 3 when
the command could not run.

## What is sent

Only `GET`, only to `compute`, `storage`, `sqladmin`, `iam` and `cloudasset` under
`googleapis.com`, and only to the paths that `cloudspartanx gcp reads` prints. Azure and Google go
through the same guard. Redirects are not followed. No listed path returns a key or a secret.

The rights of a project are read with `searchAllIamPolicies` of Cloud Asset, because
`projects.getIamPolicy` of Google is a `POST`. The sign-in asks for the scope
`cloud-platform`, which is the only one Cloud Asset takes; what can be done with it is limited by
the role.

## What is kept

The project is kept as a keyed hash and the last 4 characters of its id. Email addresses of people
and service accounts are kept as a short keyed hash. An email address or a number of 9 digits or
more in a name or a label is masked. A thing is named by its path inside the project.

## To try without Google Cloud

`CSX_GCP_SIMULATE=http://127.0.0.1:PORT` sends the requests to a server on your computer. The
output then says "Simulated Google Cloud". No real token is sent to it.

## Where the forms come from

Pages read on 1 January 2027, all under `docs.cloud.google.com`:

* Compute v1: `compute/docs/reference/rest/v1/` `networks/list`, `subnetworks/aggregatedList`,
  `firewalls/list`, `instances/aggregatedList`, `disks/aggregatedList`,
  `addresses/aggregatedList`, `instances/getEffectiveFirewalls`
* Storage: `storage/docs/json_api/v1/buckets`, `buckets/list`, `buckets/getIamPolicy`
* Cloud SQL: `sql/docs/mysql/admin-api/rest/v1/instances` and `instances/list`
* IAM: `iam/docs/reference/rest/v1/projects.serviceAccounts/list`, `iam/docs/creating-custom-roles`
* Rights: `resource-manager/reference/rest/v1/projects/getIamPolicy`,
  `asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies`
* Prices: `cloud.google.com/compute/disks-image-pricing` and `cloud.google.com/vpc/network-pricing`

## What is not confirmed

* How Google answers for a service that is not switched on. The words `SERVICE_DISABLED` and
  `accessNotConfigured` are taken as "off"; any other refusal is "refused". Both are unknown, never
  clean.
* The permission of the Cloud SQL list (`cloudsql.instances.list`) is not on the page of the read.
* That every permission of the role may go into a custom role.
* That a search of Cloud Asset always returns the policy of the project itself. When it does not,
  the rights are "partial". The search can also be some minutes behind.
* The field names of the rules of firewall policies (`match.srcIpRanges`, `layer4Configs`).

## What the problems can and cannot say

* Open ports are judged for each server by the firewall rules of its networks. When a firewall
  policy of the organisation, a folder or the network has a rule that could decide about a port,
  the port is Not checked. Load balancers and routes are not read.
* Only roles given on the project itself are read. In a project of an organisation the scan says
  that roles from above are not read.
* Google does not say who is outside your organisation. Only a `gmail.com` or `googlemail.com`
  address, or everybody, holding Owner in a project of an organisation is a finding. Other Owners
  are Not checked.
* Bucket access is judged from public access prevention, the rights of the bucket and its list.
  Lists of single objects are not read.
* The rules that you write for a project are about AWS. They do not run on Google Cloud.
* Prices: Google has no public price list that a program can read without a key. Only the rates
  of persistent disks and public IPv4 addresses could be read from the price pages, and the pages
  do not name the region of the printed rate; they are kept as `us-central1`. Servers, databases
  and buckets have no price, so a total says "at least". `tools/prices.py` does not make Google
  files. A file `gcp_prices_<region>.json` of the same form in `CSX_PRICE_DIR` is used.
  Discounts are not known.
