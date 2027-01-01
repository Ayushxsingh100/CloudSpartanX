# Read Azure

CloudSpartanX can read an Azure subscription. It only reads. It has not been tried against a real
Azure account: every test uses a local server that answers in the form of Microsoft's
documentation.

## Set it up

1. Install the extra package: `pip install -e '.[azure]'`.
2. Print the role and the steps: `cloudspartanx azure connect template`. The role holds one read
   right for each kind of list, and nothing else.
3. Somebody who may give roles runs the two `az` commands that the template prints.
4. Sign in with `az login`, then try each read:
   `cloudspartanx azure connect check --subscription <id>`.
5. Scan: `cloudspartanx scan --azure --subscription <id> --snapshot-out azure.json`.
   For several subscriptions give `--subscription` several times and `--out FOLDER`.

The exit code is 0 when everything was read and judged, 2 when something is unknown, and 3 when
the command could not run.

## What is sent

Only `GET`, only to `https://management.azure.com`, and only to the paths that
`cloudspartanx azure reads` prints. Redirects are not followed. No listed path returns a key or a
secret.

## What is kept

The subscription is kept as a keyed hash and its last 4 characters. Ids of people and groups are
kept as a short keyed hash. Any other UUID in a name or a tag is masked.

## To try without Azure

`CSX_AZURE_SIMULATE=http://127.0.0.1:PORT` sends the requests to a server on your computer. The
output then says "Simulated Azure". No real token is sent to it.

## Where the forms come from

| Read | Version | Page |
|---|---|---|
| Virtual networks | 2026-05-01 | <https://learn.microsoft.com/en-us/rest/api/virtualnetwork/virtual-networks/list-all> |
| Network security groups | 2026-05-01 | <https://learn.microsoft.com/en-us/rest/api/virtualnetwork/network-security-groups/list-all> |
| Network interfaces | 2026-05-01 | <https://learn.microsoft.com/en-us/rest/api/virtualnetwork/network-interfaces/list-all> |
| Public IP addresses | 2026-05-01 | <https://learn.microsoft.com/en-us/rest/api/virtualnetwork/public-ip-addresses/list-all> |
| Virtual machines | 2026-04-01 | <https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all> |
| Disks | 2026-03-02 | <https://learn.microsoft.com/en-us/rest/api/compute/disks/list> |
| Storage accounts | 2026-09-01 | <https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/list> |
| SQL servers | 2025-01-01 | <https://learn.microsoft.com/en-us/rest/api/sql/servers/list> |
| SQL firewall rules | 2025-01-01 | <https://learn.microsoft.com/en-us/rest/api/sql/firewall-rules/list-by-server> |
| PostgreSQL flexible servers and rules | 2025-08-01 | <https://learn.microsoft.com/en-us/rest/api/postgresql/> |
| Role assignments | 2022-04-01 | <https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription> |
| Throttling (HTTP 429) | | <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling> |
| Built-in roles | | <https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles> |
| Public price list | | <https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices> |

## What is not confirmed

* The pages of the single PostgreSQL operations did not open. Their paths come from Microsoft's
  specification repository, `Azure/azure-rest-api-specs`, under `Microsoft.DBforPostgreSQL`.
* The token scope `https://management.azure.com/.default` was not confirmed on a Microsoft page.
* The documentation does not show what `statusOnly=true` returns for virtual machines. When no
  power state comes back, the cost of the server is unknown.

## What the problems can and cannot say

* Open ports are judged for each network card, by the group of its subnet and its own group.
  Load balancers, firewalls and routes are not read.
* A role assignment does not say whether a user is a guest. Only an Owner role of a group of
  another organisation (`ForeignGroup`) is a finding. Other Owners are Not checked.
* Azure always encrypts managed disks. With `--disks-need-own-key` a disk without a key of your
  own is a finding.
* Containers of storage accounts are not read, so the finding says that public access is
  *allowed*, not that data is public.
* The rules that you write for a project are about AWS. They do not run on Azure.
* Prices are pay-as-you-go list prices in US dollars for Linux servers, managed disks and public
  IPv4 addresses, in four regions. `python tools/prices.py --azure` writes the files again.
  Databases and storage have no price, so an Azure total says "at least" when you have them.
