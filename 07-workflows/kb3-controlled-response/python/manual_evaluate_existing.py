def read_table(ssh):
    if (not isinstance(ssh, dict) or ssh.get("exit_status") != 0
            or not isinstance(ssh.get("stdout"), str)):
        return None
    from ipaddress import IPv4Network
    try:
        return [IPv4Network(line.strip(), strict=False) for line in ssh["stdout"].splitlines() if line.strip()]
    except (ValueError, TypeError, AttributeError):
        return None


def assess(plan, before, owner=None):
    if plan.get("status") != "READY" or plan.get("claim_acquired") is not True:
        return {"status": "REJECTED", "should_mutate": False}
    table = read_table(before)
    if table is None:
        return {"status": "FAILED", "should_mutate": False}
    from ipaddress import IPv4Address
    ip = IPv4Address(plan["source_ip"])
    present = any(ip in network for network in table)
    exact = any(network.prefixlen == 32 and ip in network for network in table)
    if owner and owner.get("managed") is True and not exact:
        return {"status": "RECONCILIATION_REQUIRED", "should_mutate": False}
    if plan["action"] == "block_ip":
        return {"status": "ALREADY_BLOCKED" if present else "READY", "should_mutate": not present}
    if not owner or owner.get("managed") is not True or owner.get("other_active_requests") != 0:
        return {"status": "REJECTED", "should_mutate": False}
    if present and not exact:
        return {"status": "REJECTED", "should_mutate": False}
    return {"status": "READY" if exact else "ALREADY_ABSENT", "should_mutate": exact}


def main(plan, before, state):
    return assess(plan, before, state.get("ownership"))
