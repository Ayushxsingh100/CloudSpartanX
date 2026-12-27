"""Short notes on AWS and Terraform security groups for the AI fixer, with their sources.

Written in our own words from the linked official pages. The notes are advice for the model.
They never influence the engine's decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

_TF: Final = "https://registry.terraform.io/providers/hashicorp/aws/6.53.0/docs/resources/"
_VPC: Final = "https://docs.aws.amazon.com/vpc/latest/userguide/"
_EC2: Final = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/"


@dataclass(frozen=True)
class Note:
    note_id: str
    title: str
    source: str
    text: str


NOTES: Final[tuple[Note, ...]] = (
    Note(
        "sg-separate-rules",
        "Rules kept in separate aws_security_group_rule resources",
        _TF + "security_group_rule",
        "Each aws_security_group_rule is one rule of the group named in security_group_id. To "
        "remove the access, delete that one resource and keep the group and all other rules. Do "
        "not rewrite the group and do not add inline ingress or egress blocks to it: one group "
        "must not mix inline blocks and separate rules, because they overwrite each other.",
    ),
    Note(
        "sg-inline-rules",
        "Rules written as inline ingress and egress blocks",
        _TF + "security_group",
        "When a group holds its rules as inline ingress and egress blocks, replace the whole "
        "aws_security_group block. Copy name, description, vpc_id and every ingress and egress "
        "block that must stay, and leave out only the unsafe one. Do not add an "
        "aws_security_group_rule for such a group. If no ingress rule is left, write ingress = [].",
    ),
    Note(
        "sg-inline-arguments",
        "Arguments inside inline ingress and egress blocks",
        _TF + "security_group",
        "Inline ingress and egress blocks take from_port, to_port, protocol, cidr_blocks, "
        "ipv6_cidr_blocks, security_groups, prefix_list_ids and self. Another group is named "
        "with security_groups = [aws_security_group.x.id]. The argument "
        "source_security_group_id is not valid here.",
    ),
    Note(
        "sg-rule-arguments",
        "Arguments of aws_security_group_rule",
        _TF + "security_group_rule",
        "Required: type (ingress or egress), protocol, from_port, to_port and security_group_id. "
        "Give one kind of source: cidr_blocks, ipv6_cidr_blocks, prefix_list_ids, self or "
        "source_security_group_id. The argument security_groups is not valid here, and "
        "cidr_blocks is always a list.",
    ),
    Note(
        "sg-port-range",
        "A wide port range that includes SSH",
        _VPC + "security-group-rules.html",
        "A rule covers every port from from_port to to_port, so 0 to 65535 also opens port 22. "
        "Narrow the rule to the one port the application needs, or delete it. A second rule for "
        "port 22 does not close anything, because security group rules only allow and never deny.",
    ),
    Note(
        "sg-all-protocols",
        "Protocol -1 means all traffic",
        _TF + "security_group_rule",
        'protocol = "-1" matches all protocols and all ports, and from_port and to_port must be '
        "0. As ingress from 0.0.0.0/0 it opens SSH and everything else. As egress it is the usual "
        "rule that lets a server open connections, for example to its database.",
    ),
    Note(
        "sg-ipv6",
        "IPv4 and IPv6 sources are separate",
        _VPC + "security-group-rules.html",
        "0.0.0.0/0 means every IPv4 address and ::/0 means every IPv6 address. They are set in "
        "cidr_blocks and ipv6_cidr_blocks. Closing SSH means removing both. A rule that keeps "
        'ipv6_cidr_blocks = ["::/0"] is still open to the internet.',
    ),
    Note(
        "sg-mixed-sources",
        "Private and public ranges in one rule",
        _VPC + "security-group-rules.html",
        "One rule can list several ranges. If private ranges such as 10.0.0.0/8, 172.16.0.0/12 "
        "or 192.168.0.0/16 stand next to 0.0.0.0/0, keep the rule and remove only the public "
        "range. Then people inside the network keep their access.",
    ),
    Note(
        "sg-private-ssh",
        "Safe ways to keep SSH",
        _EC2 + "security-group-rules-reference.html",
        "SSH is TCP port 22. Allow it only from a private range or from another security group, "
        "never from 0.0.0.0/0. Splitting the internet into two halves such as 0.0.0.0/1 and "
        "128.0.0.0/1 is still the whole internet. If nobody needs SSH, delete the rule.",
    ),
    Note(
        "ssm-instead-of-ssh",
        "Reach a server without open SSH",
        "https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html",
        "AWS Systems Manager Session Manager opens a shell without any inbound port, so removing "
        "the public SSH rule does not have to lock the team out. Setting it up needs an instance "
        "role and is a separate change.",
    ),
    Note(
        "sg-egress-database",
        "An application server needs egress to reach its database",
        _VPC + "vpc-security-groups.html",
        "A connection from a server to PostgreSQL on port 5432 needs two rules: egress from the "
        "server's group and ingress on the database's group. Deleting or narrowing the egress "
        "rule of the application group breaks the database link. Closing SSH never needs an "
        "egress change.",
    ),
    Note(
        "sg-stateful",
        "Security groups remember connections",
        _VPC + "vpc-security-groups.html",
        "Security groups are stateful: the answer to an allowed connection is always let through. "
        "No extra ingress rule is needed for answers from the database, and no egress rule is "
        "needed for answers to incoming requests.",
    ),
    Note(
        "sg-default-egress",
        "Terraform removes the default egress rule",
        _TF + "security_group",
        "AWS gives a new group an allow-all egress rule, but Terraform removes it. If the code "
        "has no egress rule, the server cannot open any connection. So an egress rule in the code "
        "is there for a reason and should stay.",
    ),
    Note(
        "sg-replace",
        "Changes that replace a security group",
        _TF + "security_group",
        "Changing name, description or vpc_id of an aws_security_group makes Terraform destroy "
        "and create it again, which can cut off servers that use it. Copy these values exactly "
        "when the block is rewritten.",
    ),
    Note(
        "sg-web-ports",
        "Public web ports are normal",
        _EC2 + "security-group-rules-reference.html",
        "HTTP on port 80 and HTTPS on port 443 are often open to 0.0.0.0/0 on purpose. When "
        "closing SSH, leave these rules as they are.",
    ),
)
