# getsnmp-basics
Script to collect basic information from SNMP-enabled network devices

Expects input in the form of a list of hostnames as command line arguments and/or standard input

Generates output in JSON format, one record per hostname

Collects general SNMP system information (e.g., sys.hostname, sys.description, etc.)

Identifies make and model for common network device manufacturer products (e.g., Cisco, Aruba, Palo, etc.)

Performs SNMP queries using either SNMP v2c with community string, or SNMP v3 with encrypted credentials

Requires bash, net-snmp and jq packages available on Linux distros (e.g., Ubuntu, Red Hat, etc.)


## Discovery and output

The script emits newline-delimited JSON, with one self-contained record for every host. It collects:
- sysDescr.0
- sysObjectID.0
- sysUpTime.0, exposed as sysUpTimeInstance
- Calculated sysUpTimeSeconds
- sysContact.0
- sysName.0
- sysLocation.0
- sysServices.0
- ENTITY-MIB chassis manufacturer, model, serial number, and revisions
- Juniper chassis identification OIDs
- APC PowerNet and standard UPS-MIB identification OIDs
- WTI model characteristics derived from its enterprise sysObjectID

The priority-ordered PLATFORM_LOOKUP table includes rules for:
- Cisco IOS
- Cisco IOS XE
- Cisco IOS XR
- Cisco NX-OS
- Cisco Catalyst 9800 and AireOS Wireless LAN Controllers
- Cisco UCS
- Juniper MX and EX
- Aruba AOS-CX 6300
- WTI DSM and related console appliances
- APC UPS and rack PDU products
- Arista EOS
- Fortinet FortiOS
- Palo Alto PAN-OS
- F5 BIG-IP
- Extreme Networks
- Ruckus/Brocade
- Dell and HPE networking
- Ubiquiti
- Opengear and Raritan console servers
- Eaton and Vertiv power equipment
- VMware, Windows, Linux, and generic Net-SNMP hosts

Additional rules can be inserted in the PLATFORM_LOOKUP array near line 662. Narrow model or operating-system rules should precede broader enterprise-number rules.
