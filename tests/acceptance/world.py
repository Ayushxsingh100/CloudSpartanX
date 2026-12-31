"""Small simulated AWS accounts for the acceptance tests, and helpers to read the result."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import boto3
from botocore.client import BaseClient
from botocore.exceptions import ClientError

OWN_ACCOUNT = "123456789012"
EVERYONE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}],
}
SERVERS_ONLY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def client(service: str, region: str = "us-east-1") -> Any:
    return boto3.client(service, region_name=region)


def network(region: str) -> dict[str, str]:
    """One network with two subnets and one security group."""
    ec2 = client("ec2", region)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{n}.0/24", AvailabilityZone=region + zone)[
            "Subnet"
        ]["SubnetId"]
        for n, zone in ((1, "a"), (2, "b"))
    ]
    group = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    return {"vpc": vpc, "a": subnets[0], "b": subnets[1], "sg": group}


def server(region: str, subnet: str, group: str, **more: Any) -> str:
    ec2 = client("ec2", region)
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    made = ec2.run_instances(
        ImageId=image,
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        SecurityGroupIds=[group],
        **more,
    )
    return str(made["Instances"][0]["InstanceId"])


def role(name: str, trust: dict[str, Any] = SERVERS_ONLY, **more: Any) -> str:
    made = client("iam").create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), **more
    )
    return str(made["Role"]["Arn"])


def containers(
    region: str,
    net: dict[str, str],
    *,
    target_group: str | None = None,
    privileged: bool = True,
    public_ip: str = "ENABLED",
    task_role: str = "arn:aws:iam::123456789012:role/app-role",
    environment: list[dict[str, str]] | None = None,
    command: list[str] | None = None,
    tags: list[dict[str, str]] | None = None,
) -> dict[str, str]:
    """An ECS cluster ``apps`` with the task definition ``api`` and the service ``api``."""
    ecs = client("ecs", region)
    cluster = ecs.create_cluster(clusterName="apps", tags=tags or [])["cluster"]["clusterArn"]
    definition = ecs.register_task_definition(
        family="api",
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        taskRoleArn=task_role,
        containerDefinitions=[
            {
                "name": "api",
                "image": "nginx",
                "memory": 128,
                "privileged": privileged,
                "environment": environment or [],
                "command": command or ["run"],
            }
        ],
        tags=tags or [],
    )["taskDefinition"]["taskDefinitionArn"]
    more: dict[str, Any] = {}
    if target_group:
        more["loadBalancers"] = [
            {"targetGroupArn": target_group, "containerName": "api", "containerPort": 80}
        ]
    service = ecs.create_service(
        cluster="apps",
        serviceName="api",
        taskDefinition="api",
        desiredCount=2,
        launchType="FARGATE",
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": [net["a"]],
                "securityGroups": [net["sg"]],
                "assignPublicIp": public_ip,
            }
        },
        tags=tags or [],
        **more,
    )["service"]["serviceArn"]
    return {"cluster": cluster, "definition": definition, "service": service}


def load_balancer(
    region: str,
    net: dict[str, str],
    *,
    name: str = "front",
    scheme: str = "internet-facing",
    redirect: bool = False,
    target: str | None = None,
    tags: list[dict[str, str]] | None = None,
) -> dict[str, str]:
    """An application load balancer with one HTTP listener and one target group."""
    elb = client("elbv2", region)
    more: dict[str, Any] = {"Tags": tags} if tags else {}
    balancer = elb.create_load_balancer(
        Name=name,
        Subnets=[net["a"], net["b"]],
        SecurityGroups=[net["sg"]],
        Scheme=scheme,
        **more,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    group = elb.create_target_group(
        Name=f"{name}-targets",
        Protocol="HTTP",
        Port=80,
        VpcId=net["vpc"],
        TargetType="instance" if target else "ip",
    )["TargetGroups"][0]["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=group, Targets=[{"Id": target or "10.0.1.20"}])
    action: dict[str, Any] = {"Type": "forward", "TargetGroupArn": group}
    if redirect:
        action = {
            "Type": "redirect",
            "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"},
        }
    listener = elb.create_listener(
        LoadBalancerArn=balancer, Protocol="HTTP", Port=80, DefaultActions=[action]
    )["Listeners"][0]["ListenerArn"]
    return {"balancer": balancer, "group": group, "listener": listener}


def classic_balancer(region: str, net: dict[str, str], instance: str) -> None:
    elb = client("elb", region)
    elb.create_load_balancer(
        LoadBalancerName="old-front",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}],
        Subnets=[net["a"]],
        SecurityGroups=[net["sg"]],
        Scheme="internal",
    )
    elb.register_instances_with_load_balancer(
        LoadBalancerName="old-front", Instances=[{"InstanceId": instance}]
    )


def server_group(region: str, net: dict[str, str], name: str = "workers") -> None:
    autoscaling = client("autoscaling", region)
    image = client("ec2", region).describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    autoscaling.create_launch_configuration(
        LaunchConfigurationName=name, ImageId=image, InstanceType="t3.micro"
    )
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchConfigurationName=name,
        MinSize=1,
        MaxSize=3,
        DesiredCapacity=2,
        VPCZoneIdentifier=net["b"],
    )


def alarm(region: str, name: str = "cpu-high") -> None:
    client("cloudwatch", region).put_metric_alarm(
        AlarmName=name,
        MetricName="CPUUtilization",
        Namespace="AWS/EC2",
        Statistic="Average",
        Period=60,
        EvaluationPeriods=1,
        Threshold=90,
        ComparisonOperator="GreaterThanThreshold",
        AlarmActions=["arn:aws:sns:us-east-1:123456789012:pager"],
    )


def nat_and_address(region: str, net: dict[str, str]) -> dict[str, str]:
    ec2 = client("ec2", region)
    for_nat = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=net["a"], AllocationId=for_nat)["NatGateway"]
    loose = ec2.allocate_address(Domain="vpc")["AllocationId"]
    return {"nat": nat["NatGatewayId"], "nat_address": for_nat, "loose_address": loose}


def read_set(folder: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """The index of a scan set and its snapshots by region."""
    index = json.loads((folder / "scan-set.json").read_text(encoding="utf-8"))
    snaps = {
        e["region"]: json.loads((folder / e["snapshot_file"]).read_text(encoding="utf-8"))
        for e in index["entries"]
        if e.get("snapshot_file")
    }
    return index, snaps


def records(snapshot: dict[str, Any], service: str, kind: str) -> list[dict[str, Any]]:
    return [
        r for r in snapshot["resources"] if r["service"] == service and r["resource_type"] == kind
    ]


def one(snapshot: dict[str, Any], service: str, kind: str, name: str = "") -> dict[str, Any]:
    found = [r for r in records(snapshot, service, kind) if not name or r["name"] == name]
    assert len(found) == 1, (service, kind, name, found)
    return found[0]


def all_text(folder: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(folder.rglob("*.json")))


def answer_with(monkeypatch: Any, handler: Any) -> None:
    """Let ``handler(service, operation, params, real_call)`` answer for the simulated AWS."""
    real = BaseClient._make_api_call

    def call(self: Any, operation: str, params: dict[str, Any]) -> Any:
        def onward() -> Any:
            return real(self, operation, params)

        return handler(self.meta.service_model.service_name, operation, params, onward)

    monkeypatch.setattr(BaseClient, "_make_api_call", call)


def refused(operation: str, message: str = "not allowed") -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied", "Message": message}}, operation)


def refuse(monkeypatch: Any, *actions: str, message: str = "not allowed") -> None:
    """The simulated AWS says no to these operations, for example ``ecs:ListServices``."""

    def handler(service: str, operation: str, _params: Any, onward: Any) -> Any:
        if f"{service}:{operation}" in actions:
            raise refused(operation, message)
        return onward()

    answer_with(monkeypatch, handler)


def in_region(monkeypatch: Any, region: str, action: str) -> None:
    """The simulated AWS says no to one operation, in one region only."""
    real = BaseClient._make_api_call

    def call(self: Any, operation: str, params: dict[str, Any]) -> Any:
        asked = f"{self.meta.service_model.service_name}:{operation}"
        if asked == action and self.meta.region_name == region:
            raise refused(operation)
        return real(self, operation, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", call)
