# getsnmp-basics
Script to collect basic information from SNMP-enabled network devices

Expects input in the form of a list of hostnames as command line arguments and/or standard input

Generates output in JSON format, one record per hostname

Collects general SNMP system information (e.g., sys.hostname, sys.description, etc.)

Identifies make and model for common network device manufacturer products (e.g., Cisco, Aruba, Palo, etc.)

Performs SNMP queries using either SNMP v2c with community string, or SNMP v3 with encrypted credentials

Requires bash, net-snmp and jq packages available on Linux distros (e.g., Ubuntu, Red Hat, etc.)
