# Disposable Fixora EKS test cluster

This Terraform root creates a small EKS cluster and an isolated VPC in
`us-east-1`. Terraform state is stored locally in this directory. Keep the
state file private and use this same checkout and state file for every later
plan, apply, and destroy.

Set `umask 077` in the shell before Terraform commands so local state and
backup files are created with owner-only permissions.

The default network has two availability zones, private worker subnets, public
subnets, and one NAT gateway. The cluster has two `t3.small` managed nodes by default.
The Kubernetes API has a public endpoint restricted to the Terraform runner's
current public IPv4 address. The same AWS identity running Terraform receives
cluster administrator access through an EKS access entry.

## Costs

AWS charges for the EKS control plane, EC2 worker nodes, NAT gateway hours and
data processing, public IPv4 addresses, and other consumed resources. These
charges continue while the cluster is running. Destroy the cluster as soon as
testing is finished.

## Prerequisites

- Terraform 1.5.7 or newer
- AWS CLI and kubectl on `PATH`
- AWS permissions to create EKS clusters and access entries, VPC networking,
  EC2, IAM roles and policies, and related service-linked roles
- Access to the `fixora` AWS credentials through `awsume`

The EKS and VPC modules are pinned to compatible major versions in the source;
`terraform init` records exact provider selections in the lock file. Do not
commit `terraform.tfstate`, plans, or credentials.

## Create and connect

Run these commands from this directory. Re-assume the profile after opening a
new shell, and set the region explicitly for every AWS CLI command:

```sh
awsume fixora
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
umask 077
aws sts get-caller-identity

terraform init
terraform plan -out=fixora-test.tfplan
terraform apply fixora-test.tfplan

aws eks update-kubeconfig \
  --region us-east-1 \
  --name "$(terraform output -raw cluster_name)"
kubectl get nodes
```

The default worker type is `t3.small`, which is Free Tier eligible for AWS
accounts created on or after July 15, 2025. Older accounts may need `t3.micro`;
check eligibility in the target account and region before applying. The API
allowlist defaults to the public IPv4 address reported by
`https://checkip.amazonaws.com` at plan time. If your Kubernetes client will
connect from another address, set its IPv4 CIDR in the untracked local
`terraform.tfvars`, for example:

```hcl
cluster_endpoint_public_access_cidrs = ["203.0.113.10/32", "203.0.113.20/32"]
```

Replace the documentation addresses with every operator IPv4 CIDR that needs
access. Setting `0.0.0.0/0` permits connection attempts to the public API from
any IPv4 address and increases exposure to internet scanning and attack
attempts. Use it only for a temporary test window. Re-run `terraform plan` and
review the complete endpoint allow-list before applying any changes.

## Destroy

From the same directory and with the same local state:

```sh
awsume fixora
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
umask 077
terraform destroy
```

Confirm the destroy plan removes the test cluster and its VPC before approving
it. Terraform does not remove resources created manually or outside this
state.
