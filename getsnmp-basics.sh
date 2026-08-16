#!/usr/bin/env bash

# SNMP network device discovery shell script for Linux

# Tested running on Ubuntu 24.04 LTS & 26.04 LTS querying various network devices

# Requires Ubuntu packages: snmp and jq

# Provide input with an SNMP credential and one or more hosts

# Renders output in JSON format, one record per host

# This script generated August 15, 2026 as a one-shot exercise with ChatGPT 5.6 Pro

# Contact Robert Patrick with questions

# Released to the public domain


set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C

PROGRAM=${0##*/}

usage() {
    cat <<USAGE
Usage:
  $PROGRAM [options] HOST [HOST ...]
  printf '%s\n' HOST1 HOST2 | $PROGRAM [options] [HOST ...]

Discovers one or more SNMP agents and writes one compact JSON record per host
(newline-delimited JSON / NDJSON). Positional hosts and hosts read from
non-interactive standard input are combined. Blank input lines and lines whose
first non-space character is '#' are ignored; inline comments are also allowed.

Credential selection:
  Command-line credentials override their corresponding environment variables.
  With no credentials at all, the default is SNMPv2c community "public".
  Supplying v3 credentials without --version implies SNMPv3. Supplying a
  community on the command line without --version implies SNMPv2c.

Options:
  -v, --version 1|2c|3          SNMP version
  -c, --community STRING        SNMPv1/v2c community
  -u, --username USER           SNMPv3 USM security name
  -P, --password PASS           SNMPv3 auth and privacy password
  -A, --auth-password PASS      SNMPv3 authentication password
  -X, --priv-password PASS      SNMPv3 privacy password; defaults to auth password
  -a, --auth-protocol PROTO     MD5, SHA, SHA-224, SHA-256, SHA-384, or SHA-512
                                (default: SHA)
  -x, --priv-protocol PROTO     DES, AES, AES-192, or AES-256 (default: AES)
                                Availability of non-default protocols depends on
                                the installed Net-SNMP build and target device.
  -n, --context NAME            SNMPv3 context name
  -p, --port PORT               Agent UDP port (default: 161)
  -t, --timeout SECONDS         Timeout per attempt (default: 2)
  -r, --retries COUNT           Retries after the first attempt (default: 1)
      --transport auto|udp|udp6 Transport (default: auto; IPv6 literals use udp6)
      --no-entity               Skip ENTITY-MIB chassis discovery
  -m, --machine                 Machine readable output, compact JSON
  -h, --help                    Show this help

Environment variables:
  SNMP_VERSION, SNMP_COMMUNITY
  SNMPV3_USERNAME, SNMPV3_PASSWORD
  SNMPV3_AUTH_PASSWORD, SNMPV3_PRIV_PASSWORD
  SNMPV3_AUTH_PROTOCOL, SNMPV3_PRIV_PROTOCOL, SNMPV3_CONTEXT
  SNMP_PORT, SNMP_TIMEOUT, SNMP_RETRIES, SNMP_TRANSPORT
  SNMP_DISCOVER_ENTITY          Set to 0, no, or false to skip ENTITY-MIB

Examples:
  $PROGRAM router1 switch1
  SNMP_COMMUNITY='site-ro' $PROGRAM -v 2c router1
  $PROGRAM -v 3 -u monitor -P 'long-secret' router1
  cat hosts.txt | SNMPV3_USERNAME=monitor SNMPV3_PASSWORD='long-secret' $PROGRAM

Exit status:
  0  Every host responded
  1  Discovery completed, but one or more hosts did not respond
  2  Usage, configuration, or dependency error

Security note:
  Environment variables avoid putting secrets in shell history. Command-line
  passwords can be visible in the script process list. This script writes the
  active credentials to a mode-0600 temporary Net-SNMP configuration file so
  community strings and v3 passphrases are not passed to snmpget/snmpwalk argv.
USAGE
}

fatal() {
    printf '%s: %s\n' "$PROGRAM" "$1" >&2
    exit 2
}

require_option_value() {
    [[ $# -ge 2 && -n ${2-} ]] || fatal "option $1 requires a value"
}

trim() {
    local value=${1-}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    printf '%s' "$value"
}

validate_config_string() {
    local label=$1 value=${2-}
    [[ $value != *$'\n'* && $value != *$'\r'* ]] || fatal "$label must not contain a newline"
}

normalize_version() {
    case ${1,,} in
        1|v1) printf '1' ;;
        2|2c|v2|v2c) printf '2c' ;;
        3|v3) printf '3' ;;
        *) return 1 ;;
    esac
}

normalize_auth_protocol() {
    local protocol=${1^^}
    protocol=${protocol//_/-}
    case $protocol in
        MD5) printf 'MD5' ;;
        SHA|SHA1|SHA-1) printf 'SHA' ;;
        SHA224|SHA-224) printf 'SHA-224' ;;
        SHA256|SHA-256) printf 'SHA-256' ;;
        SHA384|SHA-384) printf 'SHA-384' ;;
        SHA512|SHA-512) printf 'SHA-512' ;;
        *) return 1 ;;
    esac
}

normalize_priv_protocol() {
    local protocol=${1^^}
    protocol=${protocol//_/-}
    case $protocol in
        DES) printf 'DES' ;;
        AES|AES128|AES-128) printf 'AES' ;;
        AES192|AES-192) printf 'AES-192' ;;
        AES256|AES-256) printf 'AES-256' ;;
        *) return 1 ;;
    esac
}

# Environment-derived defaults. Specific v3 passwords take precedence over the
# shared SNMPV3_PASSWORD when both are present.
env_version=${SNMP_VERSION-}
community=${SNMP_COMMUNITY:-public}
v3_username=${SNMPV3_USERNAME-${SNMP_USERNAME-}}
shared_v3_password=${SNMPV3_PASSWORD-}
auth_password=${SNMPV3_AUTH_PASSWORD-$shared_v3_password}
priv_password=${SNMPV3_PRIV_PASSWORD-$shared_v3_password}
auth_protocol=${SNMPV3_AUTH_PROTOCOL-SHA}
priv_protocol=${SNMPV3_PRIV_PROTOCOL-AES}
context_name=${SNMPV3_CONTEXT-${SNMP_CONTEXT-}}
port=${SNMP_PORT-161}
timeout=${SNMP_TIMEOUT-2}
retries=${SNMP_RETRIES-1}
transport=${SNMP_TRANSPORT-auto}
discover_entity=${SNMP_DISCOVER_ENTITY-1}

cli_version_set=0
cli_community_set=0
cli_v3_credential_set=0
version=$env_version
jq_exec_options='-n'
hosts=()

while (($#)); do
    case $1 in
        -h|--help)
            usage
            exit 0
            ;;
        -v|--version)
            require_option_value "$1" "${2-}"
            version=$2
            cli_version_set=1
            shift 2
            ;;
        --version=*)
            version=${1#*=}
            [[ -n $version ]] || fatal "--version requires a value"
            cli_version_set=1
            shift
            ;;
        -c|--community)
            require_option_value "$1" "${2-}"
            community=$2
            cli_community_set=1
            shift 2
            ;;
        --community=*)
            community=${1#*=}
            [[ -n $community ]] || fatal "--community requires a value"
            cli_community_set=1
            shift
            ;;
        -u|--username)
            require_option_value "$1" "${2-}"
            v3_username=$2
            cli_v3_credential_set=1
            shift 2
            ;;
        --username=*)
            v3_username=${1#*=}
            [[ -n $v3_username ]] || fatal "--username requires a value"
            cli_v3_credential_set=1
            shift
            ;;
        -P|--password)
            require_option_value "$1" "${2-}"
            auth_password=$2
            priv_password=$2
            cli_v3_credential_set=1
            shift 2
            ;;
        --password=*)
            auth_password=${1#*=}
            priv_password=$auth_password
            [[ -n $auth_password ]] || fatal "--password requires a value"
            cli_v3_credential_set=1
            shift
            ;;
        -A|--auth-password)
            require_option_value "$1" "${2-}"
            auth_password=$2
            cli_v3_credential_set=1
            shift 2
            ;;
        --auth-password=*)
            auth_password=${1#*=}
            [[ -n $auth_password ]] || fatal "--auth-password requires a value"
            cli_v3_credential_set=1
            shift
            ;;
        -X|--priv-password)
            require_option_value "$1" "${2-}"
            priv_password=$2
            cli_v3_credential_set=1
            shift 2
            ;;
        --priv-password=*)
            priv_password=${1#*=}
            [[ -n $priv_password ]] || fatal "--priv-password requires a value"
            cli_v3_credential_set=1
            shift
            ;;
        -a|--auth-protocol)
            require_option_value "$1" "${2-}"
            auth_protocol=$2
            shift 2
            ;;
        --auth-protocol=*)
            auth_protocol=${1#*=}
            [[ -n $auth_protocol ]] || fatal "--auth-protocol requires a value"
            shift
            ;;
        -x|--priv-protocol)
            require_option_value "$1" "${2-}"
            priv_protocol=$2
            shift 2
            ;;
        --priv-protocol=*)
            priv_protocol=${1#*=}
            [[ -n $priv_protocol ]] || fatal "--priv-protocol requires a value"
            shift
            ;;
        -n|--context)
            require_option_value "$1" "${2-}"
            context_name=$2
            shift 2
            ;;
        --context=*)
            context_name=${1#*=}
            shift
            ;;
        -p|--port)
            require_option_value "$1" "${2-}"
            port=$2
            shift 2
            ;;
        --port=*)
            port=${1#*=}
            [[ -n $port ]] || fatal "--port requires a value"
            shift
            ;;
        -t|--timeout)
            require_option_value "$1" "${2-}"
            timeout=$2
            shift 2
            ;;
        --timeout=*)
            timeout=${1#*=}
            [[ -n $timeout ]] || fatal "--timeout requires a value"
            shift
            ;;
        -r|--retries)
            require_option_value "$1" "${2-}"
            retries=$2
            shift 2
            ;;
        --retries=*)
            retries=${1#*=}
            [[ -n $retries ]] || fatal "--retries requires a value"
            shift
            ;;
        --transport)
            require_option_value "$1" "${2-}"
            transport=$2
            shift 2
            ;;
        --transport=*)
            transport=${1#*=}
            [[ -n $transport ]] || fatal "--transport requires a value"
            shift
            ;;
        --no-entity)
            discover_entity=0
            shift
            ;;
        -m|--machine)
            jq_exec_options='-cn'
            shift
            ;;
        --)
            shift
            hosts+=("$@")
            break
            ;;
        -*)
            fatal "unknown option: $1"
            ;;
        *)
            hosts+=("$1")
            shift
            ;;
    esac
done

# Credential-family inference is applied only when --version was not explicit.
if (( ! cli_version_set )); then
    if (( cli_v3_credential_set )); then
        version=3
    elif (( cli_community_set )); then
        version=2c
    elif [[ -n $env_version ]]; then
        version=$env_version
    elif [[ -n ${SNMPV3_USERNAME-}${SNMP_USERNAME-}${SNMPV3_PASSWORD-}${SNMPV3_AUTH_PASSWORD-}${SNMPV3_PRIV_PASSWORD-} ]]; then
        version=3
    else
        version=2c
    fi
fi

if ! version=$(normalize_version "$version"); then
    fatal "SNMP version must be 1, 2c, or 3"
fi

[[ $port =~ ^[0-9]+$ ]] || fatal "port must be an integer from 1 through 65535"
port=$((10#$port))
((port >= 1 && port <= 65535)) || fatal "port must be an integer from 1 through 65535"
[[ $retries =~ ^[0-9]+$ ]] || fatal "retries must be an integer from 0 through 100"
retries=$((10#$retries))
((retries <= 100)) || fatal "retries must be an integer from 0 through 100"
[[ $timeout =~ ^([0-9]+([.][0-9]+)?|[.][0-9]+)$ ]] || fatal "timeout must be a positive number of seconds"
timeout_nonzero=${timeout//[0.]/}
[[ -n $timeout_nonzero ]] || fatal "timeout must be greater than zero"

transport=${transport,,}
case $transport in
    auto|udp|udp6) ;;
    *) fatal "transport must be auto, udp, or udp6" ;;
esac

case ${discover_entity,,} in
    0|no|false|off) discover_entity=0 ;;
    1|yes|true|on) discover_entity=1 ;;
    *) fatal "SNMP_DISCOVER_ENTITY must be a boolean value" ;;
esac

if [[ $version == 3 ]]; then
    [[ -n $v3_username ]] || fatal "SNMPv3 requires --username or SNMPV3_USERNAME"
    [[ -n $auth_password ]] || fatal "SNMPv3 requires --password/--auth-password or an SNMPV3 password variable"
    [[ ${#auth_password} -ge 8 ]] || fatal "SNMPv3 authentication password must contain at least 8 characters"
    [[ -n $priv_password ]] || priv_password=$auth_password
    [[ ${#priv_password} -ge 8 ]] || fatal "SNMPv3 privacy password must contain at least 8 characters"
    if ! auth_protocol=$(normalize_auth_protocol "$auth_protocol"); then
        fatal "unsupported authentication protocol: $auth_protocol"
    fi
    if ! priv_protocol=$(normalize_priv_protocol "$priv_protocol"); then
        fatal "unsupported privacy protocol: $priv_protocol"
    fi
    validate_config_string "SNMPv3 username" "$v3_username"
    validate_config_string "SNMPv3 authentication password" "$auth_password"
    validate_config_string "SNMPv3 privacy password" "$priv_password"
    validate_config_string "SNMPv3 context" "$context_name"
else
    [[ -n $community ]] || community=public
    validate_config_string "community" "$community"
fi

# Read optional hosts from standard input only when stdin is not a terminal.
if [[ ! -t 0 ]]; then
    while IFS= read -r input_line || [[ -n $input_line ]]; do
        input_line=${input_line%$'\r'}
        input_line=${input_line%%#*}
        input_line=$(trim "$input_line")
        [[ -n $input_line ]] || continue
        input_hosts=()
        IFS=$' \t' read -r -a input_hosts <<< "$input_line"
        hosts+=("${input_hosts[@]}")
    done
fi

if ((${#hosts[@]} == 0)); then
    usage
    exit 2
fi

normalized_hosts=()
for host in "${hosts[@]}"; do
    host=$(trim "$host")
    [[ -n $host ]] || continue
    [[ ! $host =~ [[:space:]] ]] || fatal "host values must not contain whitespace: $host"
    if [[ $host == \[*\] ]]; then
        host=${host:1:${#host}-2}
    fi
    [[ -n $host ]] || fatal "empty IPv6 host literal"
    normalized_hosts+=("$host")
done
hosts=("${normalized_hosts[@]}")

if ((${#hosts[@]} == 0)); then
    usage
    exit 2
fi

for dependency in snmpget snmpwalk jq; do
    command -v "$dependency" >/dev/null 2>&1 || fatal "missing dependency '$dependency' (install Ubuntu packages: sudo apt install snmp jq)"
done

snmp_conf_quote() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '"%s"' "$value"
}

umask 077
SNMP_CONF_DIR=$(mktemp -d "${TMPDIR:-/tmp}/snmp-discover.XXXXXXXX") || fatal "could not create a temporary directory"
mkdir -p "$SNMP_CONF_DIR/.snmp"
cleanup() {
    rm -rf -- "${SNMP_CONF_DIR:-}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

SNMP_CONF_FILE=$SNMP_CONF_DIR/snmp.conf
if [[ $version == 3 ]]; then
    {
        printf 'defAuthPassphrase %s\n' "$(snmp_conf_quote "$auth_password")"
        printf 'defPrivPassphrase %s\n' "$(snmp_conf_quote "$priv_password")"
    } > "$SNMP_CONF_FILE"
else
    printf 'defCommunity %s\n' "$(snmp_conf_quote "$community")" > "$SNMP_CONF_FILE"
fi
chmod 600 "$SNMP_CONF_FILE"

SNMP_BASE_ARGS=(-v "$version" -t "$timeout" -r "$retries")
if [[ $version == 3 ]]; then
    SNMP_BASE_ARGS+=(-l authPriv -u "$v3_username" -a "$auth_protocol" -x "$priv_protocol")
    [[ -z $context_name ]] || SNMP_BASE_ARGS+=(-n "$context_name")
fi

build_target() {
    local host=$1 selected_transport=$transport
    if [[ $selected_transport == auto ]]; then
        if [[ $host == *:* ]]; then
            selected_transport=udp6
        else
            selected_transport=udp
        fi
    fi

    if [[ $selected_transport == udp6 ]]; then
        if [[ $host == *:* ]]; then
            printf 'udp6:[%s]:%s' "$host" "$port"
        else
            printf 'udp6:%s:%s' "$host" "$port"
        fi
    else
        [[ $host != *:* ]] || return 1
        printf 'udp:%s:%s' "$host" "$port"
    fi
}

SNMP_LAST_ERROR=''
SNMP_ERROR_FILE=$SNMP_CONF_DIR/last-error

sanitize_error() {
    local message=${1-}
    message=${message//$'\r'/}
    message=${message//$'\n'/'; '}
    message=$(trim "$message")
    ((${#message} <= 600)) || message=${message:0:600}
    printf '%s' "$message"
}

clean_snmp_value() {
    local value=${1-} lower
    value=${value//$'\r'/}
    value=$(trim "$value")
    lower=${value,,}
    case $lower in
        *"no such object"*|*"no such instance"*|*"no more variables"*|*"end of mib"*)
            return 1
            ;;
    esac

    # Defensive type-prefix removal in case a local Net-SNMP build ignores an
    # output-format flag. Normally -Oqv already returns only the value.
    case $value in
        "STRING: "*) value=${value#STRING: } ;;
        "OID: "*) value=${value#OID: } ;;
        "INTEGER: "*) value=${value#INTEGER: } ;;
        "Gauge32: "*) value=${value#Gauge32: } ;;
        "Counter32: "*) value=${value#Counter32: } ;;
        "Counter64: "*) value=${value#Counter64: } ;;
        "Timeticks: "*) value=${value#Timeticks: } ;;
    esac

    if ((${#value} >= 2)) && [[ $value == \"*\" && $value == *\" ]]; then
        value=${value:1:${#value}-2}
        value=${value//\\\"/\"}
        value=${value//\\\\/\\}
    fi
    printf '%s' "$value"
}

snmp_get_value() {
    local target=$1 oid=$2 result_name=$3 output='' error_text='' rc=0 cleaned=''
    : > "$SNMP_ERROR_FILE"
    if output=$(SNMPCONFPATH="$SNMP_CONF_DIR" HOME="$SNMP_CONF_DIR" MIBS= MIBDIRS= \
        snmpget "${SNMP_BASE_ARGS[@]}" -Cf -On -Oqv -Ot -OU "$target" "$oid" 2>"$SNMP_ERROR_FILE"); then
        rc=0
    else
        rc=$?
    fi
    error_text=$(<"$SNMP_ERROR_FILE")

    if ((rc != 0)); then
        SNMP_LAST_ERROR=$(sanitize_error "$error_text")
        [[ -n $SNMP_LAST_ERROR ]] || SNMP_LAST_ERROR="snmpget exited with status $rc"
        return 1
    fi

    if ! cleaned=$(clean_snmp_value "$output"); then
        SNMP_LAST_ERROR=$(sanitize_error "$output")
        [[ -n $SNMP_LAST_ERROR ]] || SNMP_LAST_ERROR="OID is not available: $oid"
        return 1
    fi

    printf -v "$result_name" '%s' "$cleaned"
    SNMP_LAST_ERROR=''
    return 0
}

snmp_walk_pairs() {
    local target=$1 base_oid=$2 result_name=$3 output='' error_text='' rc=0
    local line oid_part value index collected_pairs=''
    : > "$SNMP_ERROR_FILE"
    if output=$(SNMPCONFPATH="$SNMP_CONF_DIR" HOME="$SNMP_CONF_DIR" MIBS= MIBDIRS= \
        snmpwalk "${SNMP_BASE_ARGS[@]}" -On -Oq -Oe -Ot -OU "$target" "$base_oid" 2>"$SNMP_ERROR_FILE"); then
        rc=0
    else
        rc=$?
    fi
    error_text=$(<"$SNMP_ERROR_FILE")

    if ((rc != 0)); then
        SNMP_LAST_ERROR=$(sanitize_error "$error_text")
        [[ -n $SNMP_LAST_ERROR ]] || SNMP_LAST_ERROR="snmpwalk exited with status $rc"
        return 1
    fi

    while IFS= read -r line; do
        line=${line%$'\r'}
        [[ -n $line ]] || continue
        oid_part=${line%%[[:space:]]*}
        [[ $oid_part == "$base_oid".* ]] || continue
        value=${line#"$oid_part"}
        value=$(trim "$value")
        if ! value=$(clean_snmp_value "$value"); then
            continue
        fi
        index=${oid_part#"$base_oid".}
        [[ $index =~ ^[0-9]+([.][0-9]+)*$ ]] || continue
        collected_pairs+="$index"$'\t'"$value"$'\n'
    done <<< "$output"

    [[ -n $collected_pairs ]] || {
        SNMP_LAST_ERROR="OID subtree is not available: $base_oid"
        return 1
    }
    collected_pairs=${collected_pairs%$'\n'}
    printf -v "$result_name" '%s' "$collected_pairs"
    SNMP_LAST_ERROR=''
    return 0
}

normalize_oid_value() {
    local oid=${1-}
    oid=$(trim "$oid")
    oid=${oid#OID: }
    if [[ $oid == iso.* ]]; then
        oid=.1.${oid#iso.}
    elif [[ $oid =~ ^[0-9] ]]; then
        oid=.$oid
    fi
    printf '%s' "$oid"
}

meaningful_model_value() {
    local value lower
    value=$(trim "${1-}")
    lower=${value,,}
    [[ -n $value ]] || return 1
    case $lower in
        unknown|none|n/a|na|not\ available|not\ applicable|not\ specified|null|0|-|chassis|system|device|"\"\"") return 1 ;;
    esac
    return 0
}

# Standard OIDs.
OID_SYS_DESCR='.1.3.6.1.2.1.1.1.0'
OID_SYS_OBJECT_ID='.1.3.6.1.2.1.1.2.0'
# sysUpTimeInstance is the scalar instance sysUpTime.0 from SNMPv2-MIB.
OID_SYS_UPTIME_INSTANCE='.1.3.6.1.2.1.1.3.0'
OID_SYS_CONTACT='.1.3.6.1.2.1.1.4.0'
OID_SYS_NAME='.1.3.6.1.2.1.1.5.0'
OID_SYS_LOCATION='.1.3.6.1.2.1.1.6.0'
OID_SYS_SERVICES='.1.3.6.1.2.1.1.7.0'

# ENTITY-MIB columns.
OID_ENT_DESCR='.1.3.6.1.2.1.47.1.1.1.1.2'
OID_ENT_CLASS='.1.3.6.1.2.1.47.1.1.1.1.5'
OID_ENT_NAME='.1.3.6.1.2.1.47.1.1.1.1.7'
OID_ENT_HW_REV='.1.3.6.1.2.1.47.1.1.1.1.8'
OID_ENT_FW_REV='.1.3.6.1.2.1.47.1.1.1.1.9'
OID_ENT_SW_REV='.1.3.6.1.2.1.47.1.1.1.1.10'
OID_ENT_SERIAL='.1.3.6.1.2.1.47.1.1.1.1.11'
OID_ENT_MFG_NAME='.1.3.6.1.2.1.47.1.1.1.1.12'
OID_ENT_MODEL_NAME='.1.3.6.1.2.1.47.1.1.1.1.13'

# Juniper JUNIPER-MIB scalar objects.
OID_JNX_BOX_CLASS='.1.3.6.1.4.1.2636.3.1.1.0'
OID_JNX_BOX_DESCR='.1.3.6.1.4.1.2636.3.1.2.0'
OID_JNX_BOX_SERIAL='.1.3.6.1.4.1.2636.3.1.3.0'
OID_JNX_BOX_REVISION='.1.3.6.1.4.1.2636.3.1.4.0'

# APC PowerNet-MIB model identifiers.
OID_APC_UPS_MODEL='.1.3.6.1.4.1.318.1.1.1.1.1.1.0'
OID_APC_RPDU_MODEL='.1.3.6.1.4.1.318.1.1.12.1.5.0'
OID_APC_SPDU_MODEL='.1.3.6.1.4.1.318.1.1.4.1.4.0'
OID_APC_RPDU2_MODEL_BASE='.1.3.6.1.4.1.318.1.1.26.2.1.8'

# Standard UPS-MIB identification objects.
OID_UPS_IDENT_MANUFACTURER='.1.3.6.1.2.1.33.1.1.1.0'
OID_UPS_IDENT_MODEL='.1.3.6.1.2.1.33.1.1.2.0'
OID_UPS_IDENT_UPS_SOFTWARE='.1.3.6.1.2.1.33.1.1.3.0'
OID_UPS_IDENT_AGENT_SOFTWARE='.1.3.6.1.2.1.33.1.1.4.0'

# Priority-ordered lookup table. Each row is:
# rule-id ~ Bash ERE applied case-insensitively to the combined fingerprint ~
# manufacturer ~ platform/OS ~ device type ~ fallback model/family
#
# Put narrow product/OS rules before broad enterprise-number rules.
PLATFORM_LOOKUP=(
    'cisco_catalyst_9800~(C9800|Catalyst[[:space:]]+9800)~Cisco~Cisco IOS XE~wireless_lan_controller~Catalyst 9800'
    'cisco_aireos_wlc~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.14179(\.|[^0-9])|AireOS|Cisco[[:space:]]+(Wireless[[:space:]]+LAN[[:space:]]+)?Controller|AIR-CT[0-9])~Cisco~Cisco AireOS~wireless_lan_controller~Wireless LAN Controller'
    'cisco_ucs~(Cisco[^|]*(UCS|Integrated Management Controller|CIMC)|(^|[^[:alnum:]])UCS[-[:space:]][A-Z0-9])~Cisco~Cisco UCS~server~UCS server'
    'cisco_nxos~(NX-OS|Nexus Operating System|Nexus[[:space:]]+[0-9]|(^|[^A-Z0-9])N[235679]K-)~Cisco~Cisco NX-OS~switch~Nexus switch'
    'cisco_ios_xr~(IOS[ -]?XR|IOSXR)~Cisco~Cisco IOS XR~router~IOS XR device'
    'cisco_ios_xe~(IOS[ -]?XE|IOSXE|_IOSXE)~Cisco~Cisco IOS XE~network_device~IOS XE device'
    'cisco_ios~(Cisco IOS Software|Internetwork Operating System)~Cisco~Cisco IOS~network_device~IOS device'
    'cisco_generic~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.9(\.|[^0-9])~Cisco~Cisco network OS~network_device~Cisco device'

    'juniper_mx~(jnxBoxDescr=[^|]*MX[0-9]|Juniper[^|]*MX[0-9]|MX[0-9][A-Z0-9-]*[^|]*JUNOS)~Juniper Networks~Junos OS~router~MX Series'
    'juniper_ex~(jnxBoxDescr=[^|]*EX[0-9]|Juniper[^|]*EX[0-9]|EX[0-9][A-Z0-9-]*[^|]*JUNOS)~Juniper Networks~Junos OS~switch~EX Series'
    'juniper_generic~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.2636(\.|[^0-9])~Juniper Networks~Junos OS~network_device~Juniper device'

    'aruba_cx_6300~(CX[ -]?6300|6300[MFL]?|(^|[^A-Z0-9])(JL65[89]A|JL66[0-8]A|JL76[2-5]A|R8S8[89]A|R8S90A)([^A-Z0-9]|$))~HPE Aruba Networking~Aruba AOS-CX~switch~CX 6300 Series'
    'aruba_aos_cx~(ArubaOS-CX|AOS-CX|ARUBAWIRED|Version[[:space:]]+FL\.[0-9]|(^|[[:space:]])FL\.[0-9])~HPE Aruba Networking~Aruba AOS-CX~switch~CX switch'
    'aruba_legacy~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.(14823|47196)(\.|[^0-9])|ArubaOS)~HPE Aruba Networking~ArubaOS~network_device~Aruba device'

    'wti_console~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.2634\.1(\.|[^0-9])~WTI - Western Telematic~WTI DSM/Console Server~remote_serial_console~DSM/console device'
    'wti_power~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.2634\.3(\.|[^0-9])~WTI - Western Telematic~WTI power controller~pdu~WTI power device'
    'wti_generic~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.2634(\.|[^0-9])~WTI - Western Telematic~WTI embedded OS~appliance~WTI device'

    'apc_rack_pdu~(apcRackPdu2Model=|apcRackPduModel=|apcLegacyPduModel=|Rack[[:space:]]+PDU|rPDU|MasterSwitch)~APC by Schneider Electric~APC PowerNet~pdu~APC Rack PDU'
    'apc_ups~(apcUpsModel=|upsIdentModel=|Smart-UPS|Symmetra|Easy UPS|Galaxy[^|]*UPS)~APC by Schneider Electric~APC PowerNet~ups~APC UPS'
    'apc_generic~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.318(\.|[^0-9])~APC by Schneider Electric~APC PowerNet~power_device~APC device'

    'arista_eos~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.30065(\.|[^0-9])|Arista[^|]*EOS)~Arista Networks~Arista EOS~switch~Arista device'
    'fortinet_fortigate~(FortiGate|FortiOS)~Fortinet~FortiOS~firewall~FortiGate'
    'fortinet_fortiswitch~(FortiSwitch)~Fortinet~FortiSwitchOS~switch~FortiSwitch'
    'fortinet_generic~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.12356(\.|[^0-9])~Fortinet~Fortinet OS~network_device~Fortinet device'
    'palo_alto~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.25461(\.|[^0-9])|PAN-OS|Palo Alto Networks)~Palo Alto Networks~PAN-OS~firewall~Palo Alto firewall'
    'f5_bigip~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.3375(\.|[^0-9])|BIG-IP)~F5~BIG-IP~load_balancer~BIG-IP appliance'
    'extreme~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.1916(\.|[^0-9])|ExtremeXOS|Switch Engine)~Extreme Networks~Extreme network OS~switch~Extreme switch'
    'ruckus_brocade~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.1991(\.|[^0-9])~CommScope Ruckus/Brocade~Brocade/Ruckus network OS~switch~Brocade/Ruckus device'
    'dell~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.674(\.|[^0-9])~Dell Technologies~Dell network/server OS~network_device~Dell device'
    'hpe~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.11(\.|[^0-9])~Hewlett Packard Enterprise~HPE network/server OS~network_device~HPE device'
    'ubiquiti~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.41112(\.|[^0-9])~Ubiquiti~Ubiquiti network OS~network_device~Ubiquiti device'
    'opengear~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.25049(\.|[^0-9])~Opengear~Opengear OS~remote_serial_console~Opengear console server'
    'raritan~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.13742(\.|[^0-9])~Raritan~Raritan embedded OS~power_device~Raritan device'
    'eaton~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.534(\.|[^0-9])~Eaton~Eaton power management~power_device~Eaton device'
    'vertiv_liebert~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.476(\.|[^0-9])~Vertiv/Liebert~Vertiv power management~power_device~Vertiv/Liebert device'
    'vmware~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.6876(\.|[^0-9])~VMware~VMware platform~hypervisor~VMware host'
    'microsoft~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.311(\.|[^0-9])~Microsoft~Windows~server~Windows host'
    'net_snmp_linux~((^|[^0-9])\.?1\.3\.6\.1\.4\.1\.8072\.3\.2\.10([^0-9]|$)|Linux[^|]*GNU|GNU/Linux)~Linux/Net-SNMP~Linux~server~Linux host'
    'net_snmp_unix~(^|[^0-9])\.?1\.3\.6\.1\.4\.1\.8072(\.|[^0-9])~Net-SNMP~Unix-like OS~server~Net-SNMP host'
)

# ENTITY-MIB output variables, reset for each host.
entityIndex=''
entityDescr=''
entityName=''
entityMfgName=''
entityModelName=''
entitySerialNumber=''
entityHardwareRevision=''
entityFirmwareRevision=''
entitySoftwareRevision=''

reset_entity_fields() {
    entityIndex=''
    entityDescr=''
    entityName=''
    entityMfgName=''
    entityModelName=''
    entitySerialNumber=''
    entityHardwareRevision=''
    entityFirmwareRevision=''
    entitySoftwareRevision=''
}

discover_entity_chassis() {
    local target=$1 class_pairs='' model_pairs='' index='' value='' candidate=''

    if snmp_walk_pairs "$target" "$OID_ENT_CLASS" class_pairs; then
        while IFS=$'\t' read -r index value; do
            if [[ $value == 3 || ${value,,} == 'chassis(3)' ]]; then
                entityIndex=$index
                break
            fi
        done <<< "$class_pairs"
    fi

    if [[ -z $entityIndex ]]; then
        if snmp_get_value "$target" "$OID_ENT_MODEL_NAME.1" candidate && meaningful_model_value "$candidate"; then
            entityIndex=1
            entityModelName=$candidate
        elif snmp_walk_pairs "$target" "$OID_ENT_MODEL_NAME" model_pairs; then
            while IFS=$'\t' read -r index value; do
                if meaningful_model_value "$value"; then
                    entityIndex=$index
                    entityModelName=$value
                    break
                fi
            done <<< "$model_pairs"
        fi
    fi

    [[ -n $entityIndex ]] || return 0

    if [[ -z $entityModelName ]]; then
        snmp_get_value "$target" "$OID_ENT_MODEL_NAME.$entityIndex" entityModelName || :
    fi
    snmp_get_value "$target" "$OID_ENT_DESCR.$entityIndex" entityDescr || :
    snmp_get_value "$target" "$OID_ENT_NAME.$entityIndex" entityName || :
    snmp_get_value "$target" "$OID_ENT_MFG_NAME.$entityIndex" entityMfgName || :
    snmp_get_value "$target" "$OID_ENT_SERIAL.$entityIndex" entitySerialNumber || :
    snmp_get_value "$target" "$OID_ENT_HW_REV.$entityIndex" entityHardwareRevision || :
    snmp_get_value "$target" "$OID_ENT_FW_REV.$entityIndex" entityFirmwareRevision || :
    snmp_get_value "$target" "$OID_ENT_SW_REV.$entityIndex" entitySoftwareRevision || :
}

# Vendor/UPS identification fields, reset for each host.
jnxBoxClass=''
jnxBoxDescr=''
jnxBoxSerialNumber=''
jnxBoxRevision=''
apcUpsModel=''
apcRackPduModel=''
apcRackPdu2Model=''
apcLegacyPduModel=''
upsIdentManufacturer=''
upsIdentModel=''
upsIdentUPSSoftwareVersion=''
upsIdentAgentSoftwareVersion=''
wtiDerivedModel=''

reset_vendor_fields() {
    jnxBoxClass=''
    jnxBoxDescr=''
    jnxBoxSerialNumber=''
    jnxBoxRevision=''
    apcUpsModel=''
    apcRackPduModel=''
    apcRackPdu2Model=''
    apcLegacyPduModel=''
    upsIdentManufacturer=''
    upsIdentModel=''
    upsIdentUPSSoftwareVersion=''
    upsIdentAgentSoftwareVersion=''
    wtiDerivedModel=''
}

derive_wti_model() {
    local oid=$1 unit_type ports outlets
    if [[ $oid =~ ^\.?1\.3\.6\.1\.4\.1\.2634\.([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
        unit_type=${BASH_REMATCH[1]}
        ports=${BASH_REMATCH[2]}
        outlets=${BASH_REMATCH[3]}
        case $unit_type in
            1)
                wtiDerivedModel="WTI console device ($ports serial ports, $outlets power outlets)"
                ;;
            3)
                wtiDerivedModel="WTI power device ($ports ports, $outlets power outlets)"
                ;;
        esac
    fi
}

query_vendor_identifiers() {
    local target=$1 sys_oid=$2 text=$3 pairs='' index='' value=''
    local combined="${sys_oid} ${text}"
    local had_nocase=0
    shopt -q nocasematch && had_nocase=1
    shopt -s nocasematch

    if [[ $combined =~ (^|[^0-9])\.?1\.3\.6\.1\.4\.1\.2636(\.|[^0-9]) || $combined =~ Juniper ]]; then
        snmp_get_value "$target" "$OID_JNX_BOX_CLASS" jnxBoxClass || :
        snmp_get_value "$target" "$OID_JNX_BOX_DESCR" jnxBoxDescr || :
        snmp_get_value "$target" "$OID_JNX_BOX_SERIAL" jnxBoxSerialNumber || :
        snmp_get_value "$target" "$OID_JNX_BOX_REVISION" jnxBoxRevision || :
    fi

    if [[ $combined =~ (^|[^0-9])\.?1\.3\.6\.1\.4\.1\.318(\.|[^0-9]) || $combined =~ (APC|Schneider|Smart-UPS|Symmetra|Rack[[:space:]]+PDU) ]]; then
        snmp_get_value "$target" "$OID_APC_UPS_MODEL" apcUpsModel || :
        snmp_get_value "$target" "$OID_APC_RPDU_MODEL" apcRackPduModel || :
        snmp_get_value "$target" "$OID_APC_SPDU_MODEL" apcLegacyPduModel || :
        if ! snmp_get_value "$target" "$OID_APC_RPDU2_MODEL_BASE.1" apcRackPdu2Model; then
            if snmp_walk_pairs "$target" "$OID_APC_RPDU2_MODEL_BASE" pairs; then
                while IFS=$'\t' read -r index value; do
                    if meaningful_model_value "$value"; then
                        apcRackPdu2Model=$value
                        break
                    fi
                done <<< "$pairs"
            fi
        fi
    fi

    if [[ $combined =~ (UPS|Smart-UPS|Symmetra|Eaton|Liebert|Vertiv|Galaxy) || -n $apcUpsModel ]]; then
        snmp_get_value "$target" "$OID_UPS_IDENT_MANUFACTURER" upsIdentManufacturer || :
        snmp_get_value "$target" "$OID_UPS_IDENT_MODEL" upsIdentModel || :
        snmp_get_value "$target" "$OID_UPS_IDENT_UPS_SOFTWARE" upsIdentUPSSoftwareVersion || :
        snmp_get_value "$target" "$OID_UPS_IDENT_AGENT_SOFTWARE" upsIdentAgentSoftwareVersion || :
    fi

    ((had_nocase)) || shopt -u nocasematch
}

append_fingerprint_value() {
    local result_name=$1 label=$2 value=${3-}
    [[ -n $(trim "$value") ]] || return 0
    printf -v "$result_name" '%s | %s=%s' "${!result_name}" "$label" "$value"
}

build_fingerprint() {
    local result_name=$1 sys_oid=$2 sys_descr=$3 assembled
    assembled="$sys_oid | $sys_descr"
    append_fingerprint_value assembled entityDescr "$entityDescr"
    append_fingerprint_value assembled entityName "$entityName"
    append_fingerprint_value assembled entityMfgName "$entityMfgName"
    append_fingerprint_value assembled entityModelName "$entityModelName"
    append_fingerprint_value assembled jnxBoxClass "$jnxBoxClass"
    append_fingerprint_value assembled jnxBoxDescr "$jnxBoxDescr"
    append_fingerprint_value assembled apcUpsModel "$apcUpsModel"
    append_fingerprint_value assembled apcRackPduModel "$apcRackPduModel"
    append_fingerprint_value assembled apcRackPdu2Model "$apcRackPdu2Model"
    append_fingerprint_value assembled apcLegacyPduModel "$apcLegacyPduModel"
    append_fingerprint_value assembled upsIdentManufacturer "$upsIdentManufacturer"
    append_fingerprint_value assembled upsIdentModel "$upsIdentModel"
    append_fingerprint_value assembled wtiDerivedModel "$wtiDerivedModel"
    printf -v "$result_name" '%s' "$assembled"
}

manufacturer=''
platform=''
deviceType=''
lookupModelHint=''
matchedBy=''

identify_platform() {
    local fingerprint=$1 rule rule_id regex rule_manufacturer rule_platform rule_type rule_model
    local had_nocase=0
    manufacturer=''
    platform=''
    deviceType=''
    lookupModelHint=''
    matchedBy=''

    shopt -q nocasematch && had_nocase=1
    shopt -s nocasematch
    for rule in "${PLATFORM_LOOKUP[@]}"; do
        IFS='~' read -r rule_id regex rule_manufacturer rule_platform rule_type rule_model <<< "$rule"
        if [[ $fingerprint =~ $regex ]]; then
            manufacturer=$rule_manufacturer
            platform=$rule_platform
            deviceType=$rule_type
            lookupModelHint=$rule_model
            matchedBy="lookup_table:$rule_id"
            break
        fi
    done
    ((had_nocase)) || shopt -u nocasematch

    if [[ -z $manufacturer ]] && meaningful_model_value "$upsIdentManufacturer"; then
        manufacturer=$upsIdentManufacturer
        platform='UPS-MIB'
        deviceType='ups'
        lookupModelHint='UPS'
        matchedBy='UPS-MIB:upsIdentManufacturer'
    elif [[ -z $manufacturer ]] && meaningful_model_value "$entityMfgName"; then
        manufacturer=$entityMfgName
        platform='Unknown'
        deviceType='unknown'
        lookupModelHint='Unknown device'
        matchedBy='ENTITY-MIB:entPhysicalMfgName'
    fi
}

extract_model_from_text() {
    local maker=$1 text=$2 result_name=$3 upper candidate_model=''
    upper=${text^^}
    case $maker in
        Cisco)
            if [[ $upper =~ (C9[0-9]{3}[A-Z0-9._/-]*|C[0-9]{4}[A-Z0-9._/-]*|CATALYST[[:space:]-]+[0-9]{4}[A-Z0-9._/-]*|N[235679]K-[A-Z0-9._/-]+|ASR[-[:space:]]?[0-9A-Z._/-]+|NCS[-[:space:]]?[0-9A-Z._/-]+|ISR[-[:space:]]?[0-9A-Z._/-]+|AIR-CT[0-9A-Z._/-]+|UCS[-[:space:]]?[A-Z0-9._/-]+) ]]; then
                candidate_model=${BASH_REMATCH[1]}
            fi
            ;;
        'Juniper Networks')
            if [[ $upper =~ (^|[^A-Z0-9])((MX|EX)[0-9][A-Z0-9-]*)($|[^A-Z0-9]) ]]; then
                candidate_model=${BASH_REMATCH[2]}
            fi
            ;;
        'HPE Aruba Networking')
            if [[ $upper =~ (CX[-[:space:]]?6300[A-Z0-9-]*|JL[0-9]{3}[A-Z]|R[0-9][A-Z0-9]{3}[A-Z]|S[0-9][A-Z0-9]{3}[A-Z]) ]]; then
                candidate_model=${BASH_REMATCH[1]}
            fi
            ;;
        'WTI - Western Telematic')
            if [[ $upper =~ (DSM-[A-Z0-9-]+) ]]; then
                candidate_model=${BASH_REMATCH[1]}
            fi
            ;;
        'APC by Schneider Electric')
            if [[ $upper =~ (AP[0-9]{4,}[A-Z0-9-]*) ]]; then
                candidate_model=${BASH_REMATCH[1]}
            fi
            ;;
    esac
    printf -v "$result_name" '%s' "$candidate_model"
}

refine_device_type() {
    local fingerprint=$1 upper
    if meaningful_model_value "$upsIdentModel" && [[ $deviceType == power_device || $deviceType == network_device || $deviceType == unknown || -z $deviceType ]]; then
        deviceType=ups
    fi
    # Never replace a specific classification such as WLC, server, PDU, or UPS.
    [[ $deviceType == network_device ]] || return 0
    upper=${fingerprint^^}
    case $platform in
        'Cisco IOS'|'Cisco IOS XE'|'Cisco network OS')
            if [[ $upper =~ (ASR|ISR|NCS|ROUTER|CISCO(8[0-9]{2}|19[0-9]{2}|29[0-9]{2}|39[0-9]{2}|4[2345][0-9]{2})) ]]; then
                deviceType=router
            elif [[ $upper =~ (CATALYST|NEXUS|SWITCH|(^|[^A-Z0-9])C(9[0-9]{3}|2960|3560|3650|3750|3850)([^A-Z0-9]|$)) ]]; then
                deviceType=switch
            fi
            ;;
    esac
}

resolve_model() {
    local fingerprint=$1 result_name=$2 source_name=$3 resolved='' source='' extracted=''

    # Vendor model objects describe the managed product more reliably than an
    # ENTITY-MIB row that may represent an embedded management card.
    if [[ $deviceType == pdu ]] && meaningful_model_value "$apcRackPdu2Model"; then
        resolved=$apcRackPdu2Model
        source='PowerNet-MIB:rPDU2IdentModelNumber'
    elif [[ $deviceType == pdu ]] && meaningful_model_value "$apcRackPduModel"; then
        resolved=$apcRackPduModel
        source='PowerNet-MIB:rPDUIdentModelNumber'
    elif [[ $deviceType == pdu ]] && meaningful_model_value "$apcLegacyPduModel"; then
        resolved=$apcLegacyPduModel
        source='PowerNet-MIB:sPDUIdentModelNumber'
    elif [[ $deviceType == ups ]] && meaningful_model_value "$apcUpsModel"; then
        resolved=$apcUpsModel
        source='PowerNet-MIB:upsBasicIdentModel'
    elif [[ $deviceType == ups ]] && meaningful_model_value "$upsIdentModel"; then
        resolved=$upsIdentModel
        source='UPS-MIB:upsIdentModel'
    elif meaningful_model_value "$wtiDerivedModel"; then
        resolved=$wtiDerivedModel
        source='WTI sysObjectID encoding'
    elif [[ $manufacturer == 'Juniper Networks' ]] && meaningful_model_value "$jnxBoxDescr"; then
        extract_model_from_text "$manufacturer" "$jnxBoxDescr" extracted
        if meaningful_model_value "$extracted"; then
            resolved=$extracted
        else
            resolved=$jnxBoxDescr
        fi
        source='JUNIPER-MIB:jnxBoxDescr'
    elif meaningful_model_value "$entityModelName"; then
        resolved=$entityModelName
        source='ENTITY-MIB:entPhysicalModelName'
    else
        extract_model_from_text "$manufacturer" "$fingerprint" extracted
        if meaningful_model_value "$extracted"; then
            resolved=$extracted
            source='text fingerprint'
        elif meaningful_model_value "$entityName"; then
            resolved=$entityName
            source='ENTITY-MIB:entPhysicalName'
        elif meaningful_model_value "$lookupModelHint"; then
            resolved=$lookupModelHint
            source='lookup table family'
        fi
    fi

    printf -v "$result_name" '%s' "$resolved"
    printf -v "$source_name" '%s' "$source"
}

uptime_seconds_from_ticks() {
    local ticks=$1 result_name=$2 decimal_ticks
    if [[ $ticks =~ ^[0-9]+$ ]]; then
        decimal_ticks=$((10#$ticks))
        printf -v "$result_name" '%d.%02d' "$((decimal_ticks / 100))" "$((decimal_ticks % 100))"
    else
        printf -v "$result_name" '%s' ''
    fi
}

emit_json_record() {
    local host=$1 timestamp=$2 responded=$3 error=$4 duration_ms=$5
    local sys_descr=$6 sys_object_id=$7 sys_uptime=$8 sys_uptime_seconds=$9
    shift 9
    local sys_contact=$1 sys_name=$2 sys_location=$3 sys_services=$4 model=$5 model_source=$6

    jq $jq_exec_options \
        --arg host "$host" \
        --arg queryTimestamp "$timestamp" \
        --argjson responded "$responded" \
        --arg snmpVersion "$version" \
        --arg securityLevel "$([[ $version == 3 ]] && printf authPriv || printf community)" \
        --arg error "$error" \
        --argjson queryDurationMs "$duration_ms" \
        --arg manufacturer "$manufacturer" \
        --arg model "$model" \
        --arg modelSource "$model_source" \
        --arg platform "$platform" \
        --arg deviceType "$deviceType" \
        --arg matchedBy "$matchedBy" \
        --arg sysDescr "$sys_descr" \
        --arg sysObjectID "$sys_object_id" \
        --arg sysUpTimeInstance "$sys_uptime" \
        --arg sysUpTimeSeconds "$sys_uptime_seconds" \
        --arg sysContact "$sys_contact" \
        --arg sysName "$sys_name" \
        --arg sysLocation "$sys_location" \
        --arg sysServices "$sys_services" \
        --arg entityIndex "$entityIndex" \
        --arg entityDescr "$entityDescr" \
        --arg entityName "$entityName" \
        --arg entityMfgName "$entityMfgName" \
        --arg entityModelName "$entityModelName" \
        --arg entitySerialNumber "$entitySerialNumber" \
        --arg entityHardwareRevision "$entityHardwareRevision" \
        --arg entityFirmwareRevision "$entityFirmwareRevision" \
        --arg entitySoftwareRevision "$entitySoftwareRevision" \
        --arg jnxBoxClass "$jnxBoxClass" \
        --arg jnxBoxDescr "$jnxBoxDescr" \
        --arg jnxBoxSerialNumber "$jnxBoxSerialNumber" \
        --arg jnxBoxRevision "$jnxBoxRevision" \
        --arg apcUpsModel "$apcUpsModel" \
        --arg apcRackPduModel "$apcRackPduModel" \
        --arg apcRackPdu2Model "$apcRackPdu2Model" \
        --arg apcLegacyPduModel "$apcLegacyPduModel" \
        --arg upsIdentManufacturer "$upsIdentManufacturer" \
        --arg upsIdentModel "$upsIdentModel" \
        --arg upsIdentUPSSoftwareVersion "$upsIdentUPSSoftwareVersion" \
        --arg upsIdentAgentSoftwareVersion "$upsIdentAgentSoftwareVersion" \
        '{
            host: $host,
            queryTimestamp: $queryTimestamp,
            responded: $responded,
            snmpVersion: $snmpVersion,
            securityLevel: $securityLevel,
            error: $error,
            queryDurationMs: $queryDurationMs,
            manufacturer: $manufacturer,
            model: $model,
            modelSource: $modelSource,
            platform: $platform,
            deviceType: $deviceType,
            matchedBy: $matchedBy,
            sysDescr: $sysDescr,
            sysObjectID: $sysObjectID,
            sysUpTimeInstance: $sysUpTimeInstance,
            sysUpTimeSeconds: $sysUpTimeSeconds,
            sysContact: $sysContact,
            sysName: $sysName,
            sysLocation: $sysLocation,
            sysServices: $sysServices,
            entityPhysical: {
                index: $entityIndex,
                descr: $entityDescr,
                name: $entityName,
                manufacturerName: $entityMfgName,
                modelName: $entityModelName,
                serialNumber: $entitySerialNumber,
                hardwareRevision: $entityHardwareRevision,
                firmwareRevision: $entityFirmwareRevision,
                softwareRevision: $entitySoftwareRevision
            },
            vendorOids: {
                jnxBoxClass: $jnxBoxClass,
                jnxBoxDescr: $jnxBoxDescr,
                jnxBoxSerialNumber: $jnxBoxSerialNumber,
                jnxBoxRevision: $jnxBoxRevision,
                apcUpsModel: $apcUpsModel,
                apcRackPduModel: $apcRackPduModel,
                apcRackPdu2Model: $apcRackPdu2Model,
                apcLegacyPduModel: $apcLegacyPduModel,
                upsIdentManufacturer: $upsIdentManufacturer,
                upsIdentModel: $upsIdentModel,
                upsIdentUPSSoftwareVersion: $upsIdentUPSSoftwareVersion,
                upsIdentAgentSoftwareVersion: $upsIdentAgentSoftwareVersion
            }
        }'
}

process_host() {
    local host=$1 target timestamp start_ns end_ns duration_ms
    local sysDescr='' sysObjectID='' sysUpTimeInstance='' sysUpTimeSeconds=''
    local sysContact='' sysName='' sysLocation='' sysServices=''
    local got_descr=0 got_object=0 responded_json=false error='' first_error='' second_error=''
    local fingerprint='' model='' modelSource=''

    reset_entity_fields
    reset_vendor_fields
    manufacturer=''
    platform=''
    deviceType=''
    lookupModelHint=''
    matchedBy=''

    timestamp=$(date -u +'%Y-%m-%dT%H:%M:%SZ')
    start_ns=$(date +%s%N)

    if ! target=$(build_target "$host"); then
        end_ns=$(date +%s%N)
        duration_ms=$(((end_ns - start_ns) / 1000000))
        error='an IPv6 literal requires --transport auto or --transport udp6'
        emit_json_record "$host" "$timestamp" false "$error" "$duration_ms" \
            '' '' '' '' '' '' '' '' '' ''
        return 1
    fi

    if snmp_get_value "$target" "$OID_SYS_DESCR" sysDescr; then
        got_descr=1
        responded_json=true
    else
        first_error=$SNMP_LAST_ERROR
    fi

    if snmp_get_value "$target" "$OID_SYS_OBJECT_ID" sysObjectID; then
        got_object=1
        responded_json=true
        sysObjectID=$(normalize_oid_value "$sysObjectID")
    else
        second_error=$SNMP_LAST_ERROR
    fi

    if [[ $responded_json == false ]]; then
        error=$first_error
        if [[ -n $second_error && $second_error != "$first_error" ]]; then
            [[ -z $error ]] || error+='; '
            error+=$second_error
        fi
        [[ -n $error ]] || error='no response to sysDescr.0 or sysObjectID.0'
        end_ns=$(date +%s%N)
        duration_ms=$(((end_ns - start_ns) / 1000000))
        emit_json_record "$host" "$timestamp" false "$error" "$duration_ms" \
            '' '' '' '' '' '' '' '' '' ''
        return 1
    fi

    # A successful probe allows the remaining independent GETs. Independent
    # requests avoid SNMPv1's all-or-nothing failure when one object is absent.
    ((got_descr)) || snmp_get_value "$target" "$OID_SYS_DESCR" sysDescr || :
    ((got_object)) || {
        if snmp_get_value "$target" "$OID_SYS_OBJECT_ID" sysObjectID; then
            sysObjectID=$(normalize_oid_value "$sysObjectID")
        fi
    }
    snmp_get_value "$target" "$OID_SYS_UPTIME_INSTANCE" sysUpTimeInstance || :
    snmp_get_value "$target" "$OID_SYS_CONTACT" sysContact || :
    snmp_get_value "$target" "$OID_SYS_NAME" sysName || :
    snmp_get_value "$target" "$OID_SYS_LOCATION" sysLocation || :
    snmp_get_value "$target" "$OID_SYS_SERVICES" sysServices || :
    uptime_seconds_from_ticks "$sysUpTimeInstance" sysUpTimeSeconds

    if ((discover_entity)); then
        discover_entity_chassis "$target"
    fi

    derive_wti_model "$sysObjectID"
    query_vendor_identifiers "$target" "$sysObjectID" "$sysDescr $entityDescr $entityModelName"
    build_fingerprint fingerprint "$sysObjectID" "$sysDescr"
    identify_platform "$fingerprint"
    refine_device_type "$fingerprint"
    resolve_model "$fingerprint" model modelSource

    end_ns=$(date +%s%N)
    duration_ms=$(((end_ns - start_ns) / 1000000))
    emit_json_record "$host" "$timestamp" true '' "$duration_ms" \
        "$sysDescr" "$sysObjectID" "$sysUpTimeInstance" "$sysUpTimeSeconds" \
        "$sysContact" "$sysName" "$sysLocation" "$sysServices" "$model" "$modelSource"
    return 0
}

overall_status=0
for host in "${hosts[@]}"; do
    if ! process_host "$host"; then
        overall_status=1
    fi
done

exit "$overall_status"
