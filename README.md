# getsnmp-basics
Script to collect basic information from SNMP-enabled network devices

Expects input in the form of a list of hostnames as command line arguments and/or standard input

Generates output in JSON format, one record per hostname

Collects general SNMP system information (e.g., sys.hostname, sys.description, etc.)

Identifies make and model for common network device manufacturer products (e.g., Cisco, Aruba, Palo, etc.)

Performs SNMP queries using either SNMP v2c with community string, or SNMP v3 with encrypted credentials

Requires bash, net-snmp and jq packages available on Linux distros (e.g., Ubuntu, Red Hat, etc.)


### Install dependencies

```bash
sudo apt update
sudo apt install -y snmp jq

chmod 0755 getsnmp-basics.sh
```

Net-SNMP supports SNMPv1, v2c, and v3, including the SNMPv3 `authPriv` security level used by the script. Net-SNMP also supports supplying credential defaults through `snmp.conf`; the script uses a temporary mode-`0600` configuration file rather than passing communities or v3 passphrases to the child `snmpget` and `snmpwalk` argument lists. ([net-snmp.org][1])

## Usage examples

With no credential options or environment variables, the script uses **SNMPv2c** with community **`public`**:

```bash
./getsnmp-basics.sh router1.example.net switch1.example.net
```

Use an environment variable for an SNMPv2c community:

```bash
SNMP_COMMUNITY='site-readonly' \
    ./getsnmp-basics.sh router1.example.net
```

Use encrypted SNMPv3 with a shared authentication/privacy password:

```bash
SNMPV3_USERNAME='monitor' \
SNMPV3_PASSWORD='replace-with-a-long-password' \
    ./getsnmp-basics.sh router1.example.net
```

Use separate SNMPv3 authentication and privacy passwords:

```bash
SNMP_VERSION=3 \
SNMPV3_USERNAME='monitor' \
SNMPV3_AUTH_PASSWORD='authentication-password' \
SNMPV3_PRIV_PASSWORD='privacy-password' \
SNMPV3_AUTH_PROTOCOL='SHA' \
SNMPV3_PRIV_PROTOCOL='AES' \
    ./getsnmp-basics.sh router1.example.net
```

Command-line credentials override environment credentials:

```bash
./getsnmp-basics.sh \
    --version 3 \
    --username monitor \
    --auth-password 'authentication-password' \
    --priv-password 'privacy-password' \
    --auth-protocol SHA \
    --priv-protocol AES \
    router1.example.net
```

Command-line passwords are visible in the parent script’s process arguments and may be retained in shell history. Environment variables are preferable for routine automation; a protected secret-file or secret manager is preferable for higher-security deployments. Net-SNMP similarly cautions against putting SNMPv3 passphrases directly in command arguments. 

Read hosts from standard input:

```bash
printf '%s\n' \
    router1.example.net \
    switch1.example.net \
    ups1.example.net |
    ./getsnmp-basics.sh
```

Combine command-line hosts and standard input:

```bash
printf '%s\n' switch2.example.net switch3.example.net |
    ./getsnmp-basics.sh router1.example.net
```

A host file may include blank lines, comments, and multiple whitespace-separated hosts:

```text
# Core routers
router1.example.net
router2.example.net

# Access switches
switch1.example.net switch2.example.net
```

```bash
./getsnmp-basics.sh < hosts.txt
```

## Discovery and output

The script emits **newline-delimited JSON**, with one self-contained record for every host. It collects:

* `sysDescr.0`
* `sysObjectID.0`
* `sysUpTime.0`, exposed as `sysUpTimeInstance`
* Calculated `sysUpTimeSeconds`
* `sysContact.0`
* `sysName.0`
* `sysLocation.0`
* `sysServices.0`
* ENTITY-MIB chassis manufacturer, model, serial number, and revisions
* Juniper chassis identification OIDs
* APC PowerNet and standard UPS-MIB identification OIDs
* WTI model characteristics derived from its enterprise `sysObjectID`

The priority-ordered `PLATFORM_LOOKUP` table includes rules for:

* Cisco IOS
* Cisco IOS XE
* Cisco IOS XR
* Cisco NX-OS
* Cisco Catalyst 9800 and AireOS Wireless LAN Controllers
* Cisco UCS
* Juniper MX and EX
* Aruba AOS-CX 6300
* WTI DSM and related console appliances
* APC UPS and rack PDU products
* Arista EOS
* Fortinet FortiOS
* Palo Alto PAN-OS
* F5 BIG-IP
* Extreme Networks
* Ruckus/Brocade
* Dell and HPE networking
* Ubiquiti
* Opengear and Raritan console servers
* Eaton and Vertiv power equipment
* VMware, Windows, Linux, and generic Net-SNMP hosts

Additional rules can be inserted in the `PLATFORM_LOOKUP` array near line ~662. Narrow model or operating-system rules should precede broader enterprise-number rules.

A successful record resembles:

```json
{
  "host": "router1.example.net",
  "queryTimestamp": "2026-08-15T20:00:00Z",
  "responded": true,
  "snmpVersion": "3",
  "securityLevel": "authPriv",
  "error": "",
  "queryDurationMs": 184,
  "manufacturer": "Cisco",
  "model": "C9300-48P",
  "modelSource": "ENTITY-MIB:entPhysicalModelName",
  "platform": "Cisco IOS XE",
  "deviceType": "switch",
  "matchedBy": "lookup_table:cisco_ios_xe",
  "sysDescr": "Cisco IOS XE Software ...",
  "sysObjectID": ".1.3.6.1.4.1.9.1.2599",
  "sysUpTimeInstance": "1234567",
  "sysUpTimeSeconds": "12345.67",
  "sysContact": "noc@example.net",
  "sysName": "router1",
  "sysLocation": "Main data center",
  "sysServices": "78",
  "entityPhysical": {
    "index": "1",
    "descr": "Cisco Catalyst 9300 chassis",
    "name": "Chassis",
    "manufacturerName": "Cisco",
    "modelName": "C9300-48P",
    "serialNumber": "XXXXXXXXXXX",
    "hardwareRevision": "",
    "firmwareRevision": "",
    "softwareRevision": ""
  },
  "vendorOids": {
    "jnxBoxClass": "",
    "jnxBoxDescr": "",
    "jnxBoxSerialNumber": "",
    "jnxBoxRevision": "",
    "apcUpsModel": "",
    "apcRackPduModel": "",
    "apcRackPdu2Model": "",
    "apcLegacyPduModel": "",
    "upsIdentManufacturer": "",
    "upsIdentModel": "",
    "upsIdentUPSSoftwareVersion": "",
    "upsIdentAgentSoftwareVersion": ""
  }
}
```

On failure, `responded` is `false`, `error` contains the Net-SNMP error, and all discovery, platform, model, and OID-result fields remain blank.

Exit statuses are:

| Status | Meaning                                              |
| -----: | ---------------------------------------------------- |
|    `0` | Every host responded                                 |
|    `1` | Discovery ran, but at least one host did not respond |
|    `2` | Usage, configuration, or dependency error            |

View all options with:

```bash
./getsnmp-basics.sh --help
```

[1]: https://www.net-snmp.org/tutorial/tutorial-5/commands/snmpv3.html
