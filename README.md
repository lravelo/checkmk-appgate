# Appgate SDP Monitoring for Checkmk

This package provides SNMP check plugins for Appgate SDP appliances.

## Requirements

- Checkmk 2.4.0 or newer
- SNMP enabled and configured for the monitored Appgate SDP appliances

The plugin detects appliances whose SNMP system description starts with
`Appgate SDP`. It uses numeric OIDs from the Appgate MIB, so the MIB does not
need to be installed on the Checkmk site.

## Services

The SNMP check plugins discover the following services:

| Service | Behavior |
| --- | --- |
| AppGate Status | OK when the appliance status is `healthy`; otherwise CRIT. |
| AppGate Database | Discovered only when the appliance reports a Controller function; CRIT for database conflicts or a node state other than `ACTIVE`, and reports database size and conflicts as metrics. |
| AppGate Replication | One service per peer; CRIT when a peer is disconnected. |
| AppGate Certificate | One service for each certificate; WARN below 60 days and CRIT below 30 days remaining. |
| AppGate License | Separate Users and Sites services; WARN at 80% utilization and CRIT at 90%. |
| AppGate Function | One service per function; CRIT when its status is not `healthy`. |
| AppGate Suspended Functions | CRIT when one or more functions are suspended; UNKNOWN for invalid suspension values. |
| AppGate Database Replication Lag | One service per replication slot; reports replay lag as a byte metric. |
| AppGate Audit Queue | CRIT when the queue reaches its limit; UNKNOWN for a non-positive limit. |

## Build the MKP

Build the package from a Checkmk site, where the `mkp` command is available:

1. Copy `appgate/agent_based/appgate.py` to
   `~/local/lib/python3/cmk_addons/plugins/appgate/agent_based/appgate.py`.
2. Copy the files in `appgate/checkman/` to
   `~/local/lib/python3/cmk_addons/plugins/appgate/checkman/`.
3. From the site, run `mkp package /path/to/appgate.info`.

The `mkp package` command creates the `.mkp` in the site's local package
directory and activates the package on that site. The plugin file and the
manual pages are included in the manifest at `appgate.info`.
When upgrading an existing installation, rediscover services so the database
service is reassigned from the core check to the controller-only database
check.

## Checkmk Exchange

The package's public project URL is
[github.com/lravelo/checkmk-appgate](https://github.com/lravelo/checkmk-appgate)
and is set as `download_url` in `appgate.info`. Before uploading, verify the
package metadata and licensing requirements for the Exchange. The plugin API
is subject to Checkmk's GPLv2 licensing terms.
