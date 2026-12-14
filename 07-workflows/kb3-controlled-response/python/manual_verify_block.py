def read_table(ssh):
    if (not isinstance(ssh, dict) or ssh.get("exit_status") != 0
            or not isinstance(ssh.get("stdout"), str)):
        return None
    from ipaddress import IPv4Network
    try:
        return [IPv4Network(line.strip(), strict=False) for line in ssh["stdout"].splitlines() if line.strip()]
    except (ValueError, TypeError, AttributeError):
        return None


def verify(plan, mutation, after):
    table = read_table(after)
    if not isinstance(mutation, dict) or mutation.get("exit_status") != 0:
        return {"status": "FAILED", "verified": False, "reconciliation_required": True,
                "mutation_attempted": True, "reason_code": "mutation_failed_or_unconfirmed"}
    # pfctl writes its table mutation count to stderr. Require one real change.
    verb = "added" if plan["action"] == "block_ip" else "deleted"
    summaries = (mutation.get("stderr") or "").splitlines() + (mutation.get("stdout") or "").splitlines()
    expected = f"1/1 addresses {verb}."
    if expected not in [line.strip() for line in summaries]:
        return {"status": "VERIFICATION_FAILED", "verified": False, "reconciliation_required": True,
                "mutation_attempted": True, "reason_code": "pfctl_mutation_count_unconfirmed"}
    from ipaddress import IPv4Address
    ip = IPv4Address(plan["source_ip"])
    if plan["action"] == "block_ip":
        verified = table is not None and any(net.prefixlen == 32 and ip in net for net in table)
        success = "BLOCKED"
    else:
        verified = table is not None and not any(ip in net for net in table)
        success = "UNBLOCKED"
    return {"status": success if verified else "VERIFICATION_FAILED", "verified": verified,
            "reconciliation_required": not verified, "verification_method": "pf_table_readback",
            "mutation_attempted": True}


def main(plan, mutation, readback):
    return verify(plan, mutation, readback)
