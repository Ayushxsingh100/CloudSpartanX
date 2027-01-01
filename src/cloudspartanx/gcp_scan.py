"""``scan --gcp``: what a project of Google Cloud holds, as a snapshot (second day, D-03).

Only the fields named here are kept. A value that an answer does not tell is None, which means
unknown. A thing is named by its path inside the project, and an account or a person only by a
short keyed hash.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Final
from urllib.parse import urlencode

from cloudspartanx import clock
from cloudspartanx.gcp_checks import judge
from cloudspartanx.gcp_client import (
    GcpClient,
    GcpError,
    GcpOffError,
    GcpRefusedError,
    url_of,
)
from cloudspartanx.identity import AccountRef, build_resource_key, load_or_create_hash_key
from cloudspartanx.phase15_checks import filter_allowed_tags
from cloudspartanx.snapshot import SNAPSHOT_SCHEMA, SNAPSHOT_TAGS, canonical_tags

Record = dict[str, Any]
_FAILURES: Final = (GcpError, GcpRefusedError)


_ADDRESS: Final = re.compile(r"[\w.+%-]+@[\w-]+(?:\.[\w-]+)+")
_LONG_NUMBER: Final = re.compile(r"\d{9,}")  # project and organisation numbers are this long


def _printable(text: str) -> str:
    """A name from a cloud is data: nothing in it may steer a terminal, and no address of a
    person or an account and no long number is kept. A short hash keeps two names apart."""

    def number(match: re.Match[str]) -> str:
        found = match.group(0)
        return f"********{found[-4:]}~{hashlib.sha256(found.encode()).hexdigest()[:8]}"

    def address(match: re.Match[str]) -> str:
        return f"********@~{hashlib.sha256(match.group(0).lower().encode()).hexdigest()[:8]}"

    text = "".join(c if c.isprintable() else "?" for c in text)
    return _LONG_NUMBER.sub(number, _ADDRESS.sub(address, text))


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str | None:
    return _printable(value) if isinstance(value, str) else None


def _flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _number(value: Any) -> int | None:
    """Google writes large numbers as text."""
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _strings(value: Any) -> list[str] | None:
    """A list of words. A list that is not there is an empty one: Google leaves it out."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None
    return sorted({_printable(v) for v in value})


def _last(value: Any) -> str | None:
    return _printable(value.rsplit("/", 1)[-1]) if isinstance(value, str) else None


def _region_of(scope: str) -> str:
    """``zones/us-east1-b`` and ``regions/us-east1`` are both in us-east1. ``global`` is global."""
    kind, _, name = scope.partition("/")
    if kind == "zones":
        return name.rsplit("-", 1)[0]
    return name or kind


class _Scan:
    def __init__(self, client: GcpClient, key: bytes) -> None:
        self.client = client
        self.key = key
        digest = hmac.new(key, f"gcp:{client.project}".encode(), hashlib.sha256).hexdigest()
        self.account = AccountRef(digest, client.project[-4:])
        self.records: list[Record] = []
        self.by_id: dict[str, Record] = {}
        # What Google calls a thing, for the next request. What is written may be masked.
        self.real: dict[str, str] = {}
        self.not_checked: list[str] = []
        self.coverage: dict[str, str] = {}

    def hidden(self, value: str) -> str:
        return hmac.new(self.key, value.lower().encode(), hashlib.sha256).hexdigest()[:16]

    def hidden_all(self, value: Any) -> list[str] | None:
        """Keys of the addresses as Google wrote them, not as they are written down."""
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return None
        return sorted({self.hidden(v) for v in value})

    def short(self, link: Any) -> str | None:
        """A link of Google as the path inside the project."""
        if not isinstance(link, str) or not link:
            return None
        _, found, rest = link.partition("projects/")
        if not found:
            return _printable(link)
        project, _, rest = rest.partition("/")
        own = project == self.client.project
        return _printable(rest if own else f"other-project/{rest}")

    def shorts(self, links: list[Any]) -> list[str]:
        return sorted({s for s in (self.short(link) for link in links) if s})

    def add(
        self,
        service: str,
        resource_type: str,
        read: str,
        aws_id: str,
        name: str,
        attributes: dict[str, Any],
        *,
        region: str = "global",
        tags: Any = None,
    ) -> str | None:
        key = build_resource_key(
            provider="gcp",
            account_hash=self.account.account_hash,
            region="all",
            service=service,
            resource_type=resource_type,
            aws_id=aws_id,
        )
        if aws_id in self.by_id:  # a page that moved while it was read: something may be missing
            self.partly(read, "an item was listed twice")
            return aws_id
        listed = [{"Key": k, "Value": _printable(str(v))} for k, v in _dict(tags).items()]
        record = {
            "key": key,
            "service": service,
            "resource_type": resource_type,
            "aws_id": aws_id,
            "region": region,
            "name": _printable(name),
            "read": read,
            "attributes": attributes,
            "tags": filter_allowed_tags(canonical_tags(listed), allowed=SNAPSHOT_TAGS),
        }
        self.by_id[aws_id] = record
        self.records.append(record)
        return aws_id

    def partly(self, read: str, why: str) -> None:
        self.coverage[read] = "partial"
        self.not_checked.append(f"{read}: {why}")

    def failed(self, read: str, error: Exception, *, some: bool = False) -> None:
        """A read that stopped: partly when something of it came, off when its service is
        switched off, else failed. None of the three is clean."""
        some = some or any(r["read"] == read for r in self.records)
        stopped = "off" if isinstance(error, GcpOffError) else "failed"
        self.coverage[read] = "partial" if some else stopped
        status = getattr(error, "status", None)
        refused = status in (401, 403) and stopped != "off"
        why = f"refused (HTTP {status})" if refused else str(error)
        self.not_checked.append(f"{read}: {why}")

    def needs(self, read: str, first: str) -> None:
        """A read of each thing of a list is no better than the list."""
        state = self.coverage.get(first)
        if state != "complete":
            some = any(r["read"] == first for r in self.records)
            self.coverage[read] = "partial" if some else state or "failed"
            self.not_checked.append(f"{read}: not everything of {first} was listed")

    def listed(self, read: str, field: str = "items") -> Any:
        """The items of a plain list."""
        for page in self.client.pages(read):
            items = page.get(field, [])  # an empty list is left out by Google
            if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
                raise GcpError("the answer has an unknown form", 200)
            if page.get("unreachable"):
                self.partly(read, "a part did not answer")
            yield from items

    def zoned(self, read: str, inside: str) -> Any:
        """(zone or region, item) of a list that is sorted by zone."""
        for page in self.client.pages(read):
            scopes = page.get("items", {})
            unreached = page.get("unreachables", [])
            if not isinstance(scopes, dict) or not isinstance(unreached, list):
                raise GcpError("the answer has an unknown form", 200)
            for scope in unreached:
                self.zone(read, str(scope), "it did not answer")
            for scope, held in sorted(scopes.items()):
                code = _dict(_dict(held).get("warning")).get("code")
                if not isinstance(held, dict) or code not in (None, "NO_RESULTS_ON_PAGE"):
                    self.zone(read, scope, f"it did not answer ({_printable(str(code))[:40]})")
                    continue
                things = _dicts(held.get(inside))
                if things:
                    self.zone(read, scope)
                for item in things:
                    yield scope, item

    def zone(self, read: str, scope: str, why: str = "") -> None:
        """The state of one zone or region of one read."""
        name = _printable(scope.rsplit("/", 1)[-1])
        if why:
            self.coverage[f"{read}/{name}"] = "failed"
            self.partly(read, f"{name}: {why}")
        else:
            self.coverage.setdefault(f"{read}/{name}", "complete")

    # -- the reads ---------------------------------------------------------------------------

    def networks(self, read: str) -> None:
        for item in self.listed(read):
            name = str(item.get("name") or "")
            self.add(
                "compute",
                "network",
                read,
                f"global/networks/{_printable(name)}",
                name,
                {"auto_subnets": _flag(item.get("autoCreateSubnetworks"))},
            )

    def subnetworks(self, read: str) -> None:
        for scope, item in self.zoned(read, "subnetworks"):
            name = str(item.get("name") or "")
            self.add(
                "compute",
                "subnetwork",
                read,
                f"{scope}/subnetworks/{_printable(name)}",
                name,
                {
                    "network_id": self.short(item.get("network")),
                    "range": _text(item.get("ipCidrRange")),
                },
                region=_region_of(scope),
            )

    def firewalls(self, read: str) -> None:
        for item in self.listed(read):
            name = str(item.get("name") or "")
            self.add(
                "compute",
                "firewall",
                read,
                f"global/firewalls/{_printable(name)}",
                name,
                {
                    "network_id": self.short(item.get("network")),
                    "direction": _text(item.get("direction", "INGRESS")),
                    "priority": _number(item.get("priority", 1000)),
                    "disabled": _flag(item.get("disabled", False)),
                    "allowed": _protocols(item.get("allowed")),
                    "denied": _protocols(item.get("denied")),
                    "source_ranges": _strings(item.get("sourceRanges")),
                    "destination_ranges": _strings(item.get("destinationRanges")),
                    "source_tags": _strings(item.get("sourceTags")),
                    "target_tags": _strings(item.get("targetTags")),
                    "source_accounts": self.hidden_all(item.get("sourceServiceAccounts")),
                    "target_accounts": self.hidden_all(item.get("targetServiceAccounts")),
                },
            )

    def instances(self, read: str) -> None:
        for scope, item in self.zoned(read, "instances"):
            name = str(item.get("name") or "")
            self.real[f"{scope}/instances/{_printable(name)}"] = name
            cards = item.get("networkInterfaces")
            told = isinstance(cards, list)
            cards = _dicts(cards)
            accounts = item.get("serviceAccounts")
            self.add(
                "compute",
                "instance",
                read,
                f"{scope}/instances/{_printable(name)}",
                name,
                {
                    "machine_type": _last(item.get("machineType")),
                    "status": _text(item.get("status")),
                    "purchase": _text(_dict(item.get("scheduling")).get("provisioningModel")),
                    "network_ids": self.shorts([c.get("network") for c in cards]) if told else None,
                    "subnetwork_ids": self.shorts([c.get("subnetwork") for c in cards]),
                    "private_addresses": (
                        sorted(_printable(str(c["networkIP"])) for c in cards if c.get("networkIP"))
                        if told
                        else None
                    ),
                    "public_addresses": (
                        sorted(
                            _printable(str(a["natIP"]))
                            for c in cards
                            for a in _dicts(c.get("accessConfigs"))
                            if a.get("natIP")
                        )
                        if told
                        else None
                    ),
                    "tags": _strings(_dict(item.get("tags")).get("items")),
                    "accounts": sorted(
                        self.hidden(str(a.get("email"))) for a in _dicts(accounts) if a.get("email")
                    ),
                    "disk_ids": self.shorts([d.get("source") for d in _dicts(item.get("disks"))]),
                    "interfaces": sorted(
                        _printable(str(c.get("name"))) for c in cards if c.get("name")
                    ),
                    "policy_told": False,
                    "started_at": _text(item.get("lastStartTimestamp")),
                    "accelerators": len(_dicts(item.get("guestAccelerators"))),
                },
                region=_region_of(scope),
                tags=item.get("labels"),
            )

    def effective_firewalls(self, read: str) -> None:
        """The firewall policies that reach each server: of organisation, folder and network."""
        servers = [r for r in self.records if r["read"] == "compute:instances"]
        self.needs(read, "compute:instances")
        for record in servers:
            zone = record["aws_id"].split("/")[1]
            name = self.real[record["aws_id"]]
            every = bool(record["attributes"]["interfaces"])
            for card in record["attributes"]["interfaces"]:
                url = url_of(read, self.client.project, zone=zone, instance=name)
                try:
                    answer = self.client.page(url + "?" + urlencode({"networkInterface": card}))
                    self._policies(read, record, card, answer.get("firewallPolicys", []))
                except _FAILURES as exc:
                    every = False
                    self.failed(read, exc, some=True)
            record["attributes"]["policy_told"] = every

    def _policies(self, read: str, record: Record, card: str, policies: Any) -> None:
        if not isinstance(policies, list):
            raise GcpError("the answer has an unknown form", 200)
        for at, policy in enumerate(policies):
            policy = _dict(policy)
            for number, rule in enumerate(_dicts(policy.get("rules"))):
                match = _dict(rule.get("match"))
                configs = match.get("layer4Configs")
                self.add(
                    "compute",
                    "policy_rule",
                    read,
                    f"{record['aws_id']}/policy/{card}-{at}-{number}",
                    str(policy.get("type") or ""),
                    {
                        "instance_id": record["aws_id"],
                        "policy_type": _text(policy.get("type")),
                        "direction": _text(rule.get("direction")),
                        "action": _text(rule.get("action")),
                        "disabled": _flag(rule.get("disabled", False)),
                        "source_ranges": _strings(match.get("srcIpRanges")),
                        "protocols": _protocols(configs, "ipProtocol"),
                    },
                    region=record["region"],
                )

    def disks(self, read: str) -> None:
        for scope, item in self.zoned(read, "disks"):
            name = str(item.get("name") or "")
            users = item.get("users")
            self.add(
                "compute",
                "disk",
                read,
                f"{scope}/disks/{_printable(name)}",
                name,
                {
                    "size_gb": _number(item.get("sizeGb")),
                    "type": _last(item.get("type")),
                    "own_key": bool(_dict(item.get("diskEncryptionKey")).get("kmsKeyName")),
                    "status": _text(item.get("status")),
                    "instance_ids": self.shorts(users if isinstance(users, list) else []),
                },
                region=_region_of(scope),
                tags=item.get("labels"),
            )

    def addresses(self, read: str) -> None:
        for scope, item in self.zoned(read, "addresses"):
            name = str(item.get("name") or "")
            users = item.get("users")
            self.add(
                "compute",
                "address",
                read,
                f"{scope}/addresses/{_printable(name)}",
                name,
                {
                    "ip_address": _text(item.get("address")),
                    "address_type": _text(item.get("addressType", "EXTERNAL")),
                    "status": _text(item.get("status")),
                    "user_ids": self.shorts(users if isinstance(users, list) else []),
                },
                region=_region_of(scope),
            )

    def buckets(self, read: str) -> None:
        for item in self.listed(read):
            name = str(item.get("name") or "")
            self.real[f"buckets/{_printable(name)}"] = name
            iam = item.get("iamConfiguration")
            of = _dict(iam)
            acl = item.get("acl")
            self.add(
                "storage",
                "bucket",
                read,
                f"buckets/{_printable(name)}",
                name,
                {
                    "public_access_prevention": (
                        _text(of.get("publicAccessPrevention", "inherited"))
                        if isinstance(iam, dict)
                        else None
                    ),
                    "uniform_access": (
                        _flag(_dict(of.get("uniformBucketLevelAccess")).get("enabled", False))
                        if isinstance(iam, dict)
                        else None
                    ),
                    "public_acl": (
                        sorted(
                            {
                                str(a.get("entity"))
                                for a in _dicts(acl)
                                if a.get("entity") in _EVERYBODY
                            }
                        )
                        if isinstance(acl, list)
                        else None
                    ),
                    "rights_told": False,
                    "public_roles": [],
                    "public_with_condition": [],
                },
                region=_printable(str(item.get("location") or "unknown").lower()),
                tags=item.get("labels"),
            )

    def bucket_rights(self, read: str) -> None:
        self.needs(read, "storage:buckets")
        for record in [r for r in self.records if r["read"] == "storage:buckets"]:
            name = self.real[record["aws_id"]]
            try:
                answer = self.client.page(url_of(read, self.client.project, bucket=name))
            except _FAILURES as exc:  # the next bucket is still asked
                self.failed(read, exc, some=True)
                continue
            public, conditional = set(), set()
            for binding in _dicts(answer.get("bindings")):
                if _EVERYBODY.intersection(_strings(binding.get("members")) or []):
                    role = _printable(str(binding.get("role")))
                    (conditional if binding.get("condition") else public).add(role)
            record["attributes"].update(
                rights_told=True,
                public_roles=sorted(public),
                public_with_condition=sorted(conditional),
            )

    def sql_instances(self, read: str) -> None:
        for item in self.listed(read):
            name = str(item.get("name") or "")
            settings = _dict(item.get("settings"))
            network = settings.get("ipConfiguration")
            of = _dict(network)
            allowed = of.get("authorizedNetworks", [])
            self.add(
                "sql",
                "instance",
                read,
                f"instances/{_printable(name)}",
                name,
                {
                    "engine": _text(item.get("databaseVersion")),
                    "tier": _text(settings.get("tier")),
                    "disk_gb": _number(settings.get("dataDiskSizeGb")),
                    "disk_type": _text(settings.get("dataDiskType")),
                    "availability": _text(settings.get("availabilityType")),
                    "state": _text(item.get("state")),
                    "public_ip": (
                        _flag(of.get("ipv4Enabled", False)) if isinstance(network, dict) else None
                    ),
                    "networks": (
                        _strings([a.get("value") for a in _dicts(allowed) if a.get("value")])
                        if isinstance(network, dict) and isinstance(allowed, list)
                        else None
                    ),
                    "ssl_mode": _text(of.get("sslMode")),
                    "require_ssl": _flag(of.get("requireSsl")),
                },
                region=_printable(str(item.get("region") or "unknown")),
                tags=settings.get("userLabels"),
            )

    def service_accounts(self, read: str) -> None:
        for item in self.listed(read, "accounts"):
            email = str(item.get("email") or "")
            if not email:
                self.partly(read, "an account without an address was not read")
                continue
            kind = _default_account(email)
            name = {
                "default_compute": "default compute account",
                "default_appengine": "default App Engine account",
            }.get(kind, email.split("@")[0])
            self.add(
                "iam",
                "service_account",
                read,
                f"serviceAccounts/{self.hidden(email)}",
                name,
                {"kind": kind, "disabled": _flag(item.get("disabled", False))},
            )

    def project_rights(self, read: str) -> None:
        """Who holds which role on the project itself."""
        own = f"//cloudresourcemanager.googleapis.com/projects/{self.client.project}"
        found = False
        for result in self.listed(read, "results"):
            if result.get("resource") != own:
                continue
            found = True
            inside = bool(result.get("organization"))
            for binding in _dicts(_dict(result.get("policy")).get("bindings")):
                role = _printable(str(binding.get("role") or ""))
                # As Google wrote them: what is written down is only the hash and the kind.
                members = binding.get("members")
                for member in sorted({m for m in members or [] if isinstance(m, str)}):
                    kind, _, who = member.partition(":")
                    hidden = self.hidden(member)
                    self.add(
                        "project",
                        "binding",
                        read,
                        f"bindings/{role}/{hidden}",
                        role,
                        {
                            "role": role,
                            "member_kind": kind,
                            "member": hidden,
                            "default_account": (
                                kind == "serviceAccount" and _default_account(who) != "own"
                            ),
                            # An address of a mail service for everybody, in a project of an
                            # organisation, is not one of that organisation.
                            "consumer_address": kind == "user"
                            and who.lower().rsplit("@", 1)[-1] in _CONSUMER,
                            "in_organization": inside,
                            "conditional": bool(binding.get("condition")),
                        },
                    )
        if not found:  # every project has somebody who holds a role on it
            self.partly(read, "the rights of the project were not among the answers")


_EVERYBODY: Final = frozenset(
    {"allUsers", "allAuthenticatedUsers", "user-allUsers", "user-allAuthenticatedUsers"}
)
_CONSUMER: Final = frozenset({"gmail.com", "googlemail.com"})


def _default_account(email: str) -> str:
    """Which of the accounts Google makes by itself this is."""
    text = email.lower()
    if text.endswith("-compute@developer.gserviceaccount.com"):
        return "default_compute"
    if text.endswith("@appspot.gserviceaccount.com"):
        return "default_appengine"
    return "own"


def _protocols(value: Any, field: str = "IPProtocol") -> list[str] | None:
    """``tcp``, ``tcp:22`` or ``tcp:20-25``. None when it cannot be read."""
    if value is None:
        return []
    if not isinstance(value, list):
        return None
    found = set()
    for entry in value:
        protocol = _dict(entry).get(field)
        ports = _dict(entry).get("ports", [])
        if not isinstance(protocol, str) or not isinstance(ports, list):
            return None
        word = _printable(protocol.lower())
        found.update(f"{word}:{port}" for port in ports)
        if not ports:
            found.add(word)
    return sorted(found)


def scan_gcp(client: GcpClient) -> dict[str, Any]:
    """Every read of one project, as one snapshot."""
    scan = _Scan(client, load_or_create_hash_key())
    captured = clock.utc_now()
    steps = {  # a list before the reads of each of its things
        "compute:networks": scan.networks,
        "compute:subnetworks": scan.subnetworks,
        "compute:firewalls": scan.firewalls,
        "compute:instances": scan.instances,
        "compute:effective_firewalls": scan.effective_firewalls,
        "compute:disks": scan.disks,
        "compute:addresses": scan.addresses,
        "storage:buckets": scan.buckets,
        "storage:bucket_rights": scan.bucket_rights,
        "sql:instances": scan.sql_instances,
        "iam:service_accounts": scan.service_accounts,
        "project:rights": scan.project_rights,
    }
    for read, step in steps.items():
        scan.coverage.setdefault(read, "complete")
        try:
            step(read)
        except _FAILURES as exc:  # the other reads still run
            scan.failed(read, exc)
    snapshot = {
        "schema": SNAPSHOT_SCHEMA,
        "cloud": "gcp",
        "captured_at": captured.isoformat(),
        "account_hash": scan.account.account_hash,
        "account_last4": scan.account.account_last4,
        "region": "all",
        "coverage": {read: scan.coverage[read] for read in sorted(scan.coverage)},
        "resources": sorted(scan.records, key=lambda r: r["key"]),
        "not_checked": sorted(set(scan.not_checked)),
        "findings": [],
    }
    findings, unjudged, _ = judge(snapshot)
    snapshot["findings"] = findings
    snapshot["not_checked"] = sorted(set(scan.not_checked) | set(unjudged))
    return snapshot
