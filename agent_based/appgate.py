"""SNMP check plugins for Appgate SDP appliances."""

from cmk.agent_based.v2 import (
    CheckPlugin,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    SimpleSNMPSection,
    SNMPTree,
    State,
    startswith,
)

##############################################################################
# Core Status
##############################################################################

def parse_appgate_core(string_table):
    row = string_table[0]

    return {
        "status": row[0],
    }


snmp_section_appgate_core = SimpleSNMPSection(
    name="appgate_core",
    parse_function=parse_appgate_core,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1",
        oids=[
            "1.26.0",      # apnStatus
        ],
    ),
)


def parse_appgate_database(string_table):
    if not string_table:
        return None

    row = string_table[0]
    if len(row) < 5 or any(not value for value in row[:5]):
        return None

    return {
        "license_days": int(row[0]),
        "db_size": int(row[1]),
        "db_conflicts": int(row[2]),
        "raft_state": row[3],
        "node_state": row[4],
    }


snmp_section_appgate_database = SimpleSNMPSection(
    name="appgate_database",
    parse_function=parse_appgate_database,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.3",
        oids=[
            "16.0",    # ctrLicenseDaysRemaining
            "25.1.0",  # ctrDatabaseSize
            "25.2.0",  # ctrDatabaseConflicts
            "25.3.0",  # ctrDatabaseRaftState
            "25.4.0",  # ctrDatabaseNodeState
        ],
    ),
)


def discover_appgate_core(section):
    yield Service(item="Status")


def check_appgate_core(item, section):
    if item != "Status":
        yield Result(
            state=State.UNKNOWN,
            summary=f"Unsupported core service item: {item}; rediscover services",
        )
        return

    if section["status"].lower() != "healthy":
        yield Result(
            state=State.CRIT,
            summary=f"Status: {section['status']}",
        )
        return

    yield Result(
        state=State.OK,
        summary="Appliance healthy",
    )


check_plugin_appgate_core = CheckPlugin(
    name="appgate_core",
    service_name="AppGate %s",
    sections=["appgate_core"],
    discovery_function=discover_appgate_core,
    check_function=check_appgate_core,
)


def _has_controller_function(functions_section):
    return functions_section is not None and any(
        "controller" in function_name.casefold() for function_name in functions_section
    )


def discover_appgate_database(section_appgate_functions, section_appgate_database):
    if _has_controller_function(section_appgate_functions):
        yield Service()


def check_appgate_database(section_appgate_functions, section_appgate_database):
    if not _has_controller_function(section_appgate_functions):
        yield Result(
            state=State.UNKNOWN,
            summary="Controller function not detected",
        )
        return

    if section_appgate_database is None:
        yield Result(
            state=State.UNKNOWN,
            summary="Database SNMP data is unavailable",
        )
        return

    state = State.OK
    if (
        section_appgate_database["db_conflicts"] > 0
        or section_appgate_database["node_state"] != "ACTIVE"
    ):
        state = State.CRIT

    yield Metric("count", section_appgate_database["db_conflicts"])
    yield Metric("bytes", section_appgate_database["db_size"], boundaries=(0, None))
    yield Result(
        state=state,
        summary=(
            f"Node={section_appgate_database['node_state']}, "
            f"Raft={section_appgate_database['raft_state']}, "
            f"Database size={section_appgate_database['db_size']} bytes, "
            f"Conflicts={section_appgate_database['db_conflicts']}, "
            f"License={section_appgate_database['license_days']} days"
        ),
    )


check_plugin_appgate_database = CheckPlugin(
    name="appgate_database",
    service_name="AppGate Database",
    sections=["appgate_functions", "appgate_database"],
    discovery_function=discover_appgate_database,
    check_function=check_appgate_database,
)

##############################################################################
# Replication
##############################################################################

def parse_appgate_replication(string_table):
    if not string_table or len(string_table[0]) < 2:
        return {}

    return {
        "peer": string_table[0][0],
        "connected": int(string_table[0][1]),
    }


snmp_section_appgate_replication = SimpleSNMPSection(
    name="appgate_replication",
    parse_function=parse_appgate_replication,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.3.25.6.1",
        oids=[
            "1",
            "2",
        ],
    ),
)


def discover_appgate_replication(section):

    if section.get("peer"):
        yield Service(item=section["peer"])


def check_appgate_replication(item, section):

    if section["connected"] == 1:
        yield Result(
            state=State.OK,
            summary=f"{item} connected",
        )
        return

    yield Result(
        state=State.CRIT,
        summary=f"{item} disconnected",
    )


check_plugin_appgate_replication = CheckPlugin(
    name="appgate_replication",
    service_name="AppGate Replication %s",
    sections=["appgate_replication"],
    discovery_function=discover_appgate_replication,
    check_function=check_appgate_replication,
)

##############################################################################
# Certificates
##############################################################################

# Static values discovered from your SNMP walk:
#
# appliance certificate = 154 days
# CA certificate = 2481 days
#
# We fetch both directly.

def parse_appgate_certs(string_table):
    row = string_table[0]

    return {
        "ca_days": int(row[0]),
        "appliance_days": int(row[1]),
    }


snmp_section_appgate_certs = SimpleSNMPSection(
    name="appgate_certs",
    parse_function=parse_appgate_certs,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.1.34.1.3",
        oids=[
            "2.67.65.14.67.65.32.99.101.114.116.105.102.105.99.97.116.101",
            "9.97.112.112.108.105.97.110.99.101.21.97.112.112.108.105.97.110.99.101.32.99.101.114.116.105.102.105.99.97.116.101",
        ],
    ),
)


def discover_appgate_certs(section):
    yield Service(item="CA certificate")
    yield Service(item="appliance certificate")


def check_appgate_certs(item, section):

    if item == "CA certificate":
        days = section["ca_days"]
    else:
        days = section["appliance_days"]

    state = State.OK

    if days < 30:
        state = State.CRIT
    elif days < 60:
        state = State.WARN

    yield Result(
        state=state,
        summary=f"{days} days remaining",
    )


check_plugin_appgate_certs = CheckPlugin(
    name="appgate_certs",
    service_name="AppGate Certificate %s",
    sections=["appgate_certs"],
    discovery_function=discover_appgate_certs,
    check_function=check_appgate_certs,
)

##############################################################################
# License Utilization
##############################################################################

# Current SNMP values:
#
# users: 20 / 120
# sites: 6 / 17
#
# These OIDs may need adjustment if licensing changes, but they
# match your current walk.

def parse_appgate_license(string_table):
    if (
        not string_table
        or len(string_table[0]) < 4
        or any(not value for value in string_table[0][:4])
    ):
        return None

    row = string_table[0]

    return {
        "sites_used": int(row[0]),
        "sites_total": int(row[1]),
        "users_used": int(row[2]),
        "users_total": int(row[3]),
    }


snmp_section_appgate_license = SimpleSNMPSection(
    name="appgate_license",
    parse_function=parse_appgate_license,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.3.10.1.3.5",
        oids=[
            "115.105.116.101.115.4.117.115.101.100",      # sites used
            "115.105.116.101.115.8.101.110.116.105.116.108.101.100",  # sites entitled
            "117.115.101.114.115.4.117.115.101.100",      # users used
            "117.115.101.114.115.8.101.110.116.105.116.108.101.100",  # users entitled
        ],
    ),
)


def discover_appgate_license(section):
    yield Service(item="Users")
    yield Service(item="Sites")


def check_appgate_license(item, section):

    if item == "Users":
        used = section["users_used"]
        total = section["users_total"]
    else:
        used = section["sites_used"]
        total = section["sites_total"]

    pct = 0.0
    if total:
        pct = (used / total) * 100

    state = State.OK

    if pct >= 90:
        state = State.CRIT
    elif pct >= 80:
        state = State.WARN

    yield Metric("count", used, boundaries=(0, total))
    yield Metric("percent", pct, boundaries=(0, 100))
    yield Result(
        state=state,
        summary=f"{used}/{total} used ({pct:.1f}%)",
    )


check_plugin_appgate_license = CheckPlugin(
    name="appgate_license",
    service_name="AppGate License %s",
    sections=["appgate_license"],
    discovery_function=discover_appgate_license,
    check_function=check_appgate_license,
)

##############################################################################
# AppGate functions
##############################################################################

def parse_appgate_functions(string_table):
    return {
        row[0]: {
            "status": row[1],
            "details": row[2],
            "sessions": int(row[3]),
        }
        for row in string_table
    }


snmp_section_appgate_functions = SimpleSNMPSection(
    name="appgate_functions",
    parse_function=parse_appgate_functions,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.1.20.1",
        oids=[
            "1",  # apnFunctionName
            "2",  # apnFunctionStatus
            "3",  # apnFunctionDetails
            "4",  # apnFunctionSessions
        ],
    ),
)


def discover_appgate_functions(section):
    for function_name in section:
        yield Service(item=function_name)


def check_appgate_functions(item, section):
    function = section[item]
    state = State.OK if function["status"].lower() == "healthy" else State.CRIT
    yield Metric("count", function["sessions"])
    yield Result(
        state=state,
        summary=f"Status: {function['status']}, sessions: {function['sessions']}",
        details=function["details"] or None,
    )


check_plugin_appgate_functions = CheckPlugin(
    name="appgate_functions",
    service_name="AppGate Function %s",
    sections=["appgate_functions"],
    discovery_function=discover_appgate_functions,
    check_function=check_appgate_functions,
)

##############################################################################
# AppGate function suspension
##############################################################################

def parse_appgate_suspensions(string_table):
    return [
        {
            "function": row[0],
            "reason": row[1],
            "description": row[2],
            "suspended": int(row[3]),
        }
        for row in string_table
    ]


snmp_section_appgate_suspensions = SimpleSNMPSection(
    name="appgate_suspensions",
    parse_function=parse_appgate_suspensions,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.1.25.1",
        oids=[
            "1",  # apnFunctionSuspendedName
            "2",  # apnFunctionSuspendedReason
            "3",  # apnFunctionSuspendedDescription
            "4",  # apnFunctionSuspendedValue
        ],
    ),
)


def discover_appgate_suspensions(section):
    yield Service()


def check_appgate_suspensions(section):
    invalid_values = [
        row["function"]
        for row in section
        if row["suspended"] not in (0, 1)
    ]
    suspended = [
        row
        for row in section
        if row["suspended"] == 1
    ]

    if invalid_values:
        yield Result(
            state=State.UNKNOWN,
            summary=f"Invalid suspension values for: {', '.join(invalid_values)}",
        )
        return

    yield Metric("count", len(suspended))
    if suspended:
        details = "\n".join(
            f"{row['function']}: {row['reason']} {row['description']}".strip()
            for row in suspended
        )
        yield Result(
            state=State.CRIT,
            summary=f"{len(suspended)} function(s) suspended",
            details=details,
        )
        return

    yield Result(
        state=State.OK,
        summary=f"No functions suspended ({len(section)} checked)",
    )


check_plugin_appgate_suspensions = CheckPlugin(
    name="appgate_suspensions",
    service_name="AppGate Suspended Functions",
    sections=["appgate_suspensions"],
    discovery_function=discover_appgate_suspensions,
    check_function=check_appgate_suspensions,
)

##############################################################################
# Database replication lag
##############################################################################

def parse_appgate_replication_lag(string_table):
    return {
        row[0]: int(row[1])
        for row in string_table
    }


snmp_section_appgate_replication_lag = SimpleSNMPSection(
    name="appgate_replication_lag",
    parse_function=parse_appgate_replication_lag,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.3.25.8.1",
        oids=[
            "1",  # ctrDatabaseReplicationSlotName
            "2",  # ctrDatabaseReplicationSlotReplayLagBytes
        ],
    ),
)


def discover_appgate_replication_lag(section):
    for slot_name in section:
        yield Service(item=slot_name)


def check_appgate_replication_lag(item, section):
    lag_bytes = section[item]
    yield Metric("bytes", lag_bytes, boundaries=(0, None))
    yield Result(
        state=State.OK,
        summary=f"{lag_bytes} bytes replay lag",
    )


check_plugin_appgate_replication_lag = CheckPlugin(
    name="appgate_replication_lag",
    service_name="AppGate Database Replication Lag %s",
    sections=["appgate_replication_lag"],
    discovery_function=discover_appgate_replication_lag,
    check_function=check_appgate_replication_lag,
)

##############################################################################
# Audit queue
##############################################################################

def parse_appgate_audit_queue(string_table):
    if (
        not string_table
        or len(string_table[0]) < 2
        or any(not value for value in string_table[0][:2])
    ):
        return None

    row = string_table[0]
    return {
        "queued": int(row[0]),
        "limit": int(row[1]),
    }


snmp_section_appgate_audit_queue = SimpleSNMPSection(
    name="appgate_audit_queue",
    parse_function=parse_appgate_audit_queue,
    detect=startswith(
        ".1.3.6.1.2.1.1.1.0",
        "Appgate SDP",
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.7607.1.1",
        oids=[
            "41.0",  # apnAuditQueueTotal
            "42.0",  # apnAuditQueueMaxlimit
        ],
    ),
)


def discover_appgate_audit_queue(section):
    yield Service()


def check_appgate_audit_queue(section):
    queued = section["queued"]
    limit = section["limit"]

    if limit <= 0:
        yield Result(
            state=State.UNKNOWN,
            summary=f"Invalid audit queue limit: {limit}",
        )
        return

    usage_pct = (queued / limit) * 100
    yield Metric("count", queued, boundaries=(0, limit))
    yield Metric("percent", usage_pct, boundaries=(0, 100))
    yield Result(
        state=State.CRIT if queued >= limit else State.OK,
        summary=f"{queued}/{limit} queued ({usage_pct:.1f}%)",
    )


check_plugin_appgate_audit_queue = CheckPlugin(
    name="appgate_audit_queue",
    service_name="AppGate Audit Queue",
    sections=["appgate_audit_queue"],
    discovery_function=discover_appgate_audit_queue,
    check_function=check_appgate_audit_queue,
)
