# GCP experiment

Terraform provisions a single-zone cluster with private IPs. The experiment
controller runs on node 0. The driver uploads the binaries and each node's own
configuration over IAP SSH. TLS keys and the sender's payload stay out of
Terraform state.

## Prerequisites

- Terraform 1.5+, Google Cloud CLI, jq, and Python 3.11+
- A Linux x86-64 build machine compatible with Ubuntu 24.04
- A GCP project with Compute Engine and IAP enabled, enough quota for the VMs,
  credentials for Terraform, and permission to connect via IAP SSH

## Provision and run

From this directory, provision the VMs.

```sh
terraform init
terraform apply -var project=YOUR_PROJECT -var n=7
```

From the repository root, send a file with (n=7), (t=2), (c=1),
and shareholders 3 and 4 as readers.

```sh
./deploy/gcp/run_sweep.sh ./payload.bin ./data/gcp.json 2 1 3,4 cbrb-h
```

Run the command once per group of parameters. It uses a new directory in
each VM's SSH account. The controller exits after its timeout, and the
directories remain available for inspection. The private controller HTTP
API is for experiment coordination on this VPC. Peer messages use mutual
TLS. The controller certificate is verified using its pinned signing key.

When finished, destroy the experiment VMs with the same Terraform
arguments used for provisioning.

## Clock synchronization

Set up chrony with a common UTC source on each VM and enable its Linux
kernel synchronization via `rtcsync`. The runner checks each host with
`chronyc waitsync` and selects the UTC experiment clock for the controller
and all nodes. It uses the Linux NTP maximum-error estimate at each event.
Keep the clock disciplined in slew mode during the measurement interval.

The reported uncertainty includes the release clock's and delivery clocks'
error estimates. The recovery figure displays the largest per-run clock
uncertainty at each plotted median. Results with unsynchronized clocks or
an ambiguous observation-window cutoff are excluded from that figure and
identified in the CSV.
