"""``scan --azure``: what Azure holds, as a snapshot (second day, C-04).

Only the fields named here are kept. A value that an answer does not tell is None, which means
unknown. "" means that the answer says there is none. An id is kept without the subscription, and
the id of a person or a group only as a short keyed hash.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterator
from typing import Any, Final

from cloudspartanx import clock
from cloudspartanx.azure_checks import ASKED_OWN_KEY, judge
from cloudspartanx.azure_client import (
    READS,
    AzureClient,
    AzureError,
    AzureRefusedError,
)
from cloudspartanx.identity import AccountRef, build_resource_key, load_or_create_hash_key
from cloudspartanx.phase15_checks import filter_allowed_tags
from cloudspartanx.snapshot import SNAPSHOT_SCHEMA, SNAPSHOT_TAGS, canonical_tags

_GUID: Final = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")

Record = dict[str, Any]


def _printable(text: str) -> str:
    """A name from a cloud is data: nothing in it may steer a terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _mask(text: str) -> str:
    text = _printable(text)
    return _GUID.sub(lambda m: f"********{m.group(0)[-4:]}", text)


def _mask_id(text: str) -> str:
    """The same for an id. A short hash keeps two names apart that differ in the hidden part."""

    def one(match: re.Match[str]) -> str:
        number = match.group(0).lower()
        return f"********{number[-4:]}~{hashlib.sha256(number.encode()).hexdigest()[:8]}"

    return _GUID.sub(one, _printable(text))


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str | None:
    return _mask(value) if isinstance(value, str) else None


def _flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _number(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _one_or_many(properties: dict[str, Any], one: str, many: str) -> list[str] | None:
    """Azure writes one value in one field, or several in another. None when neither is there."""
    values = properties.get(many)
    found = [v for v in values if isinstance(v, str)] if isinstance(values, list) else []
    if isinstance(properties.get(one), str) and properties[one]:
        found.append(properties[one])
    if found:
        return sorted(set(found))
    return [] if isinstance(values, list) else None


class _Scan:
    def __init__(self, client: AzureClient, key: bytes) -> None:
        self.client = client
        self.key = key
        digest = hmac.new(key, client.subscription.encode(), hashlib.sha256).hexdigest()
        self.account = AccountRef(digest, client.subscription[-4:])
        self.records: list[Record] = []
        self.seen: set[str | None] = set()
        self.not_checked: list[str] = []
        self.coverage: dict[str, str] = {}

    def short(self, resource_id: Any) -> str | None:
        """An id without the subscription, in small letters: Azure does not tell them apart."""
        if not isinstance(resource_id, str):
            return None
        text = resource_id.lower().strip("/")
        parts = text.split("/")
        if len(parts) > 2 and parts[0] == "subscriptions":
            rest = "/".join(parts[2:])
            own = parts[1] == self.client.subscription.lower()
            text = rest if own else f"other-subscription/{rest}"
        return _mask_id(text)

    def reference(self, properties: dict[str, Any], name: str) -> str | None:
        """The id another resource is named by. "" when there is none."""
        if name not in properties or properties[name] is None:
            return ""
        return self.short(_dict(properties[name]).get("id"))

    def references(self, values: Any) -> list[str]:
        return sorted({r for r in (self.short(v.get("id")) for v in _dicts(values)) if r})

    def add(
        self,
        service: str,
        resource_type: str,
        read: str,
        item: dict[str, Any],
        attributes: dict[str, Any],
        *,
        location: Any = None,
        name: str | None = None,
        aws_id: str | None = None,
    ) -> str | None:
        short = aws_id or self.short(item.get("id"))
        if not short:
            self.not_checked.append(f"{read}: an item without an id was not read")
            self.coverage[read] = "partial"
            return None
        key = build_resource_key(
            provider="azure",
            account_hash=self.account.account_hash,
            region="all",
            service=service,
            resource_type=resource_type,
            aws_id=short,
        )
        if key in self.seen:  # a page that moved while it was read: something may be missing
            self.not_checked.append(f"{read}: an item was listed twice")
            self.coverage[read] = "partial"
            return short
        self.seen.add(key)
        tags = item.get("tags")
        # Masked first: the filter would hide only the end of an id, and leave its start.
        listed = [{"Key": k, "Value": _mask(str(v))} for k, v in _dict(tags).items()]
        kept = filter_allowed_tags(canonical_tags(listed), allowed=SNAPSHOT_TAGS)
        where = location or item.get("location")
        self.records.append(
            {
                "key": key,
                "service": service,
                "resource_type": resource_type,
                "aws_id": short,
                "region": where.lower() if isinstance(where, str) else "unknown",
                "name": _mask(str(item.get("name") or "")) if name is None else name,
                "read": read,
                "attributes": attributes,
                "tags": kept,
            }
        )
        return short

    def items(self, read: str, **names: str) -> Iterator[dict[str, Any]]:
        yield from self.client.items(read, **names)

    def failed(self, read: str, error: Exception) -> None:
        """A read that stopped: partly when something of it came, else failed."""
        some = any(r["read"] == read for r in self.records)
        self.coverage[read] = "partial" if some else "failed"
        status = getattr(error, "status", None)
        why = f"refused (HTTP {status})" if status in (401, 403) else str(error)
        self.not_checked.append(f"{read}: {why}")

    def virtual_networks(self, read: str) -> None:
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            space = _dict(properties.get("addressSpace")).get("addressPrefixes")
            network = self.add(
                "network",
                "virtual_network",
                read,
                item,
                {
                    "address_prefixes": (
                        [_mask(p) for p in space if isinstance(p, str)]
                        if isinstance(space, list)
                        else None
                    )
                },
            )
            for subnet in _dicts(properties.get("subnets")):
                inner = subnet.get("properties")
                of = _dict(inner)
                self.add(
                    "network",
                    "subnet",
                    read,
                    subnet,
                    {
                        "network_id": network,
                        "address_prefixes": _one_or_many(of, "addressPrefix", "addressPrefixes"),
                        "security_group_id": (
                            self.reference(of, "networkSecurityGroup")
                            if isinstance(inner, dict)
                            else None
                        ),
                    },
                    location=item.get("location"),
                )

    def security_groups(self, read: str) -> None:
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            group = self.add(
                "network",
                "security_group",
                read,
                item,
                {
                    "subnet_ids": self.references(properties.get("subnets")),
                    "interface_ids": self.references(properties.get("networkInterfaces")),
                    "rules_told": isinstance(properties.get("securityRules"), list),
                },
            )
            own = self.records[-1] if group else None
            for field, is_default in (("securityRules", False), ("defaultSecurityRules", True)):
                if not isinstance(properties.get(field), list):
                    if not is_default:  # without its rules nothing is known about the group
                        self.not_checked.append(f"{read}: the rules of a group were not told")
                        self.coverage[read] = "partial"
                    continue
                for rule in _dicts(properties[field]):
                    added = self._rule(read, rule, group, item.get("location"), is_default)
                    if not added and own:  # a rule that was not read could have closed a port
                        own["attributes"]["rules_told"] = False

    def _rule(
        self, read: str, rule: dict[str, Any], group: str | None, location: Any, is_default: bool
    ) -> str | None:
        of = _dict(rule.get("properties"))
        sources = _one_or_many(of, "sourceAddressPrefix", "sourceAddressPrefixes")
        targets = _one_or_many(of, "destinationAddressPrefix", "destinationAddressPrefixes")
        source_groups = self.references(of.get("sourceApplicationSecurityGroups"))
        target_groups = self.references(of.get("destinationApplicationSecurityGroups"))
        return self.add(
            "network",
            "security_rule",
            read,
            rule,
            {
                "group_id": group,
                "direction": _text(of.get("direction")),
                "access": _text(of.get("access")),
                "priority": _number(of.get("priority")),
                "protocol": _text(of.get("protocol")),
                "source_prefixes": sources if sources or not source_groups else [],
                "source_ports": _one_or_many(of, "sourcePortRange", "sourcePortRanges"),
                "source_groups": source_groups,
                "destination_prefixes": targets if targets or not target_groups else [],
                "destination_ports": _one_or_many(
                    of, "destinationPortRange", "destinationPortRanges"
                ),
                "destination_groups": target_groups,
                "is_default": is_default,
            },
            location=location,
        )

    def interfaces(self, read: str) -> None:
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            told = isinstance(properties.get("ipConfigurations"), list)
            settings = [
                _dict(c.get("properties")) for c in _dicts(properties.get("ipConfigurations"))
            ]
            application = [g for s in settings for g in _dicts(s.get("applicationSecurityGroups"))]
            self.add(
                "network",
                "interface",
                read,
                item,
                {
                    "security_group_id": (
                        self.reference(properties, "networkSecurityGroup")
                        if isinstance(item.get("properties"), dict)
                        else None
                    ),
                    "subnet_ids": (
                        self.references([s.get("subnet") for s in settings]) if told else None
                    ),
                    "public_address_ids": (
                        self.references([s.get("publicIPAddress") for s in settings])
                        if told
                        else None
                    ),
                    "private_addresses": (
                        sorted(
                            a
                            for a in (s.get("privateIPAddress") for s in settings)
                            if isinstance(a, str)
                        )
                        if told
                        else None
                    ),
                    "application_group_ids": self.references(application),
                    "machine_id": self.reference(properties, "virtualMachine"),
                },
            )

    def public_addresses(self, read: str) -> None:
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            self.add(
                "network",
                "public_address",
                read,
                item,
                {
                    "ip_address": _text(properties.get("ipAddress")),
                    "allocation": _text(properties.get("publicIPAllocationMethod")),
                    "sku": _text(_dict(item.get("sku")).get("name")),
                    "attached_to": self.reference(properties, "ipConfiguration"),
                },
            )

    def power_states(self, read: str) -> dict[str, str]:
        """Whether each server runs. Asked apart: when it is not told, it is unknown."""
        states: dict[str, str] = {}
        try:
            for item in self.client.items(read, query="&statusOnly=true"):
                view = _dict(_dict(item.get("properties")).get("instanceView"))
                for status in _dicts(view.get("statuses")):
                    code = str(status.get("code") or "")
                    server = self.short(item.get("id"))
                    if server and code.startswith("PowerState/"):
                        states[server] = code.split("/", 1)[1].lower()
        except (AzureError, AzureRefusedError) as exc:
            self.not_checked.append(f"{read}: the power states were not told ({exc})")
        return states

    def virtual_machines(self, read: str) -> None:
        states: dict[str, str] | None = None
        for item in self.items(read):
            states = self.power_states(read) if states is None else states
            properties = _dict(item.get("properties"))
            storage = _dict(properties.get("storageProfile"))
            disks = [_dict(storage.get("osDisk")), *_dicts(storage.get("dataDisks"))]
            cards = _dict(properties.get("networkProfile")).get("networkInterfaces")
            self.add(
                "compute",
                "virtual_machine",
                read,
                item,
                {
                    "vm_size": _text(_dict(properties.get("hardwareProfile")).get("vmSize")),
                    "os_type": _text(_dict(storage.get("osDisk")).get("osType")),
                    "interface_ids": self.references(cards) if isinstance(cards, list) else None,
                    "disk_ids": (
                        self.references([d.get("managedDisk") for d in disks]) if storage else None
                    ),
                    "power_state": states.get(self.short(item.get("id")) or ""),
                    "purchase": _text(properties.get("priority")),
                },
            )

    def disks(self, read: str) -> None:
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            attached = self.short(item.get("managedBy")) if item.get("managedBy") else ""
            self.add(
                "compute",
                "disk",
                read,
                item,
                {
                    "size_gb": _number(properties.get("diskSizeGB")),
                    "sku": _text(_dict(item.get("sku")).get("name")),
                    "encryption_type": _text(_dict(properties.get("encryption")).get("type")),
                    "state": _text(properties.get("diskState")),
                    "machine_id": attached,
                },
            )

    def storage_accounts(self, read: str) -> None:
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            rules = _dict(properties.get("networkAcls"))
            self.add(
                "storage",
                "account",
                read,
                item,
                {
                    "public_blob_access": _flag(properties.get("allowBlobPublicAccess")),
                    "https_only": _flag(properties.get("supportsHttpsTrafficOnly")),
                    "public_network_access": _text(properties.get("publicNetworkAccess")),
                    "network_default_action": _text(rules.get("defaultAction")),
                    "sku": _text(_dict(item.get("sku")).get("name")),
                },
            )

    def _databases(self, read: str, service: str, rules_read: str) -> None:
        self.coverage.setdefault(rules_read, "complete")
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            public = properties.get("publicNetworkAccess")
            if service == "postgresql":
                public = _dict(properties.get("network")).get("publicNetworkAccess")
            of_server = {"public_network_access": _text(public), "rules_told": False}
            server = self.add(service, "server", read, item, of_server)
            parts = str(item.get("id") or "").split("/")
            if not server or len(parts) != 9:
                self.not_checked.append(f"{rules_read}: the rules of a server were not asked for")
                self.coverage[rules_read] = "partial"
                continue
            try:
                every = True
                for rule in self.items(rules_read, group=parts[4], server=parts[8]):
                    of = _dict(rule.get("properties"))
                    every &= bool(
                        self.add(
                            service,
                            "firewall_rule",
                            rules_read,
                            rule,
                            {
                                "server_id": server,
                                "start_address": _text(of.get("startIpAddress")),
                                "end_address": _text(of.get("endIpAddress")),
                            },
                            location=item.get("location"),
                        )
                    )
                of_server["rules_told"] = every
            except (AzureError, AzureRefusedError) as exc:  # the next server is still asked
                self.failed(rules_read, exc)

    def role_assignments(self, read: str) -> None:
        marker = "/providers/microsoft.authorization/roleassignments/"
        for item in self.items(read):
            properties = _dict(item.get("properties"))
            scope = properties.get("scope")
            level, where = None, None
            if isinstance(scope, str):
                parts = scope.lower().strip("/").split("/")
                if "managementgroups" in parts:  # its name can be the id of the tenant
                    level, where = "management_group", ""
                elif parts == [""]:
                    level, where = "root", ""
                elif len(parts) == 2:
                    level, where = "subscription", ""
                else:
                    level = "resource_group" if len(parts) == 4 else "resource"
                    where = self.short(scope)
            role = properties.get("roleDefinitionId")
            who = properties.get("principalId")
            principal = None
            if isinstance(who, str):
                principal = hmac.new(self.key, who.lower().encode(), hashlib.sha256).hexdigest()
            own = str(item.get("id") or "").lower()
            self.add(
                "authorization",
                "role_assignment",
                read,
                item,
                {
                    # The last part of a role id names the role, not a person.
                    "role_id": role.rsplit("/", 1)[-1].lower() if isinstance(role, str) else None,
                    "principal": principal[:16] if principal else None,
                    "principal_type": _text(properties.get("principalType")),
                    "scope_level": level,
                    "scope": where,
                },
                name="",
                aws_id=marker.strip("/") + "/" + own.rsplit("/", 1)[-1] if own else None,
            )


def scan_azure(client: AzureClient, *, own_key: bool = False) -> dict[str, Any]:
    """Every read of one subscription, as one snapshot."""
    scan = _Scan(client, load_or_create_hash_key())
    captured = clock.utc_now()
    steps = {
        "network:virtual_networks": scan.virtual_networks,
        "network:security_groups": scan.security_groups,
        "network:interfaces": scan.interfaces,
        "network:public_addresses": scan.public_addresses,
        "compute:virtual_machines": scan.virtual_machines,
        "compute:disks": scan.disks,
        "storage:accounts": scan.storage_accounts,
        "sql:servers": lambda read: scan._databases(read, "sql", "sql:firewall_rules"),
        "postgresql:servers": lambda read: scan._databases(
            read, "postgresql", "postgresql:firewall_rules"
        ),
        "authorization:role_assignments": scan.role_assignments,
    }
    for read, step in steps.items():
        scan.coverage.setdefault(read, "complete")
        try:
            step(read)
        except (AzureError, AzureRefusedError) as exc:  # the other reads still run
            scan.failed(read, exc)
            rules = {
                "sql:servers": "sql:firewall_rules",
                "postgresql:servers": "postgresql:firewall_rules",
            }.get(read)
            if rules:  # rules of servers that were not listed were not read either
                scan.failed(rules, exc)
    snapshot = {
        "schema": SNAPSHOT_SCHEMA,
        "cloud": "azure",
        "captured_at": captured.isoformat(),
        "account_hash": scan.account.account_hash,
        "account_last4": scan.account.account_last4,
        "region": "all",
        "coverage": {read: scan.coverage[read] for read in sorted(READS)},
        "resources": sorted(scan.records, key=lambda r: r["key"]),
        "not_checked": sorted(set(scan.not_checked)),
        "findings": [],
    }
    if own_key:  # the wish for disks with an own key, kept with what was read
        snapshot["coverage"][ASKED_OWN_KEY] = scan.coverage["compute:disks"]
    findings, unjudged, _ = judge(snapshot)
    snapshot["findings"] = findings
    snapshot["not_checked"] = sorted(set(scan.not_checked) | set(unjudged))
    return snapshot
