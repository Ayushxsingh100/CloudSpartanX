"""The Azure and Google Cloud part of the example: two small made-up estates (second day, E-03).

A local server answers like the two clouds, and the real scans of the product read it.
No real Azure or Google Cloud is used.
"""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Final
from urllib.parse import urlsplit

from cloudspartanx import azure_client, gcp_client
from cloudspartanx.azure_scan import scan_azure
from cloudspartanx.gcp_scan import scan_gcp

SUBSCRIPTION: Final = "-".join(("1" * 8, "2" * 4, "3" * 4, "4" * 4, "5" * 12))  # made up
PROJECT: Final = "example-shop"
_NET: Final = "Microsoft.Network"
_ZONE: Final = "europe-west1-b"
_BASE: Final = f"https://www.googleapis.com/compute/v1/projects/{PROJECT}"


def _id(group: str, provider: str, *parts: str) -> str:
    top = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{group}/providers/{provider}"
    return "/".join((top, *parts))


def _item(resource_id: str, properties: dict[str, Any], **more: Any) -> dict[str, Any]:
    name = resource_id.rsplit("/", 1)[-1]
    return {"id": resource_id, "name": name, "properties": properties, **more}


def _azure() -> dict[str, Any]:
    nsg = _id("web", _NET, "networkSecurityGroups", "shop-front")
    subnet = _id("web", _NET, "virtualNetworks", "shop", "subnets", "web")
    card = _id("web", _NET, "networkInterfaces", "shop-card")
    address = _id("web", _NET, "publicIPAddresses", "shop-address")
    machine = _id("web", "Microsoft.Compute", "virtualMachines", "shop-web")
    disk = _id("web", "Microsoft.Compute", "disks", "shop-web-disk")
    here = {"location": "westeurope"}
    ssh = {
        "direction": "Inbound",
        "access": "Allow",
        "priority": 100,
        "protocol": "Tcp",
        "sourceAddressPrefix": "*",
        "sourcePortRange": "*",
        "destinationAddressPrefix": "*",
        "destinationPortRange": "22",
    }
    network = {
        "addressSpace": {"addressPrefixes": ["10.0.0.0/16"]},
        "subnets": [
            _item(subnet, {"addressPrefix": "10.0.1.0/24", "networkSecurityGroup": {"id": nsg}})
        ],
    }
    ip = {
        "privateIPAddress": "10.0.1.4",
        "subnet": {"id": subnet},
        "publicIPAddress": {"id": address},
    }
    server = {
        "hardwareProfile": {"vmSize": "Standard_B2s"},
        "networkProfile": {"networkInterfaces": [{"id": card}]},
        "storageProfile": {"osDisk": {"osType": "Linux", "managedDisk": {"id": disk}}},
    }
    files = {
        "supportsHttpsTrafficOnly": True,
        "allowBlobPublicAccess": True,
        "publicNetworkAccess": "Enabled",
        "networkAcls": {"defaultAction": "Allow"},
    }
    listed = {
        "network:virtual_networks": [
            _item(_id("web", _NET, "virtualNetworks", "shop"), network, **here)
        ],
        "network:security_groups": [
            _item(
                nsg,
                {
                    "securityRules": [_item(nsg + "/securityRules/ssh", ssh)],
                    "defaultSecurityRules": [],
                    "subnets": [{"id": subnet}],
                },
                **here,
            )
        ],
        "network:interfaces": [
            _item(
                card,
                {"ipConfigurations": [{"properties": ip}], "virtualMachine": {"id": machine}},
                **here,
            )
        ],
        "network:public_addresses": [
            _item(address, {"publicIPAllocationMethod": "Static"}, sku={"name": "Standard"}, **here)
        ],
        "compute:virtual_machines": [_item(machine, server, **here)],
        "compute:disks": [
            _item(disk, {"diskSizeGB": 64}, sku={"name": "Premium_LRS"}, managedBy=machine, **here)
        ],
        "storage:accounts": [
            _item(
                _id("data", "Microsoft.Storage", "storageAccounts", "shopfiles"),
                files,
                sku={"name": "Standard_LRS"},
                **here,
            )
        ],
    }
    top = f"/subscriptions/{SUBSCRIPTION}"
    return {top + azure_client.READS[read].path: {"value": items} for read, items in listed.items()}


def _google() -> dict[str, Any]:
    def path(read: str, **names: str) -> str:
        return urlsplit(gcp_client.url_of(read, PROJECT, **names)).path

    network = f"{_BASE}/global/networks/shop"
    firewall = {
        "name": "shop-ssh",
        "network": network,
        "direction": "INGRESS",
        "priority": 1000,
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
    }
    card = {"name": "nic0", "network": network, "accessConfigs": [{"natIP": "203.0.113.20"}]}
    instance = {
        "name": "shop-worker",
        "machineType": f"{_BASE}/zones/{_ZONE}/machineTypes/e2-medium",
        "status": "RUNNING",
        "networkInterfaces": [card],
        "disks": [{"source": f"{_BASE}/zones/{_ZONE}/disks/shop-worker"}],
    }
    disk = {
        "name": "shop-worker",
        "sizeGb": "50",
        "type": f"{_BASE}/zones/{_ZONE}/diskTypes/pd-ssd",
    }
    zone = f"zones/{_ZONE}"
    public = {"role": "roles/storage.objectViewer", "members": ["allUsers"]}
    return {
        path("compute:networks"): {"items": [{"name": "shop", "autoCreateSubnetworks": False}]},
        path("compute:firewalls"): {"items": [firewall]},
        path("compute:instances"): {"items": {zone: {"instances": [instance]}}},
        path("compute:effective_firewalls", zone=_ZONE, instance="shop-worker"): {},
        path("compute:disks"): {"items": {zone: {"disks": [disk]}}},
        path("storage:buckets"): {
            "items": [
                {"name": "example-shop-files", "location": "EU", "iamConfiguration": {}, "acl": []}
            ]
        },
        path("storage:bucket_rights", bucket="example-shop-files"): {"bindings": [public]},
    }


@contextmanager
def _answering(answers: dict[str, Any]) -> Iterator[str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(answers.get(self.path.split("?")[0], {"value": []})).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def snapshots() -> list[dict[str, Any]]:
    """One snapshot of each made-up estate, as the product writes it."""
    with _answering(_azure()) as url:
        client = azure_client.AzureClient(SUBSCRIPTION, token=lambda: "simulated", simulate=url)
        azure = scan_azure(client)
    with _answering(_google()) as url:
        google = scan_gcp(gcp_client.GcpClient(PROJECT, token=lambda: "simulated", simulate=url))
    return [azure, google]
