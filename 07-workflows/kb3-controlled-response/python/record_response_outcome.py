from tracecat_registry.core.table import delete_row, insert_row, lookup, update_row

LEDGER = "kb3_response_ledger"
ACTIVE = "reserved"


def keys(plan):
    target = "|".join((plan["firewall"], plan["table"], plan["source_ip"]))
    request = plan["request_id"]
    return {
        "lock": "lock:" + target,
        "owner": "ownership:" + target,
        "consume": "consume:" + request,
        "result": "result:" + request,
    }


async def get(table, key):
    return await lookup(table=table, column="record_key", value=key)


async def add(table, key, fields):
    row = {"record_key": key, **fields}
    try:
        await insert_row(table=table, row_data=row, upsert=False)
    except Exception:
        existing = await get(table, key)
        if existing:
            return False
        raise
    saved = await get(table, key)
    if not saved or any(saved.get(k) != v for k, v in row.items()):
        raise RuntimeError("ledger_insert_readback_mismatch")
    return True


def binding(plan, execution):
    return {"request_id": plan["request_id"], "owner_execution": execution,
            "firewall": plan["firewall"], "firewall_table": plan["table"],
            "source_ip": plan["source_ip"], "action": plan["action"]}


async def release(table, key, execution, request):
    lock = await get(table, key)
    if (not lock or lock.get("record_type") != "execution_claim" or
            lock.get("owner_execution") != execution or lock.get("request_id") != request):
        raise RuntimeError("claim_owner_mismatch")
    await delete_row(table=table, row_id=lock["id"])
    # Another request can acquire the same key after this row is deleted.
    after = await get(table, key)
    if after and after.get("id") == lock["id"]:
        raise RuntimeError("claim_release_unverified")


async def acquire(table, plan, execution):
    if plan.get("execution_enabled") is not True or plan.get("status") != "READY" or not execution:
        return {"claim_acquired": False, "claim_status": "OPERATOR_ACCESS_UNVERIFIED"}
    q = keys(plan)
    if await get(table, q["consume"]) or await get(table, q["result"]):
        return {"claim_acquired": False, "claim_status": "REQUEST_ALREADY_USED"}
    fields = binding(plan, execution)
    if not await add(table, q["lock"], {**fields, "record_type": "execution_claim", "status": ACTIVE}):
        return {"claim_acquired": False, "claim_status": "TARGET_BUSY_OR_RECONCILIATION_REQUIRED"}
    # A failure after locking leaves the lock in place for reconciliation.
    if not await add(table, q["consume"], {**fields, "record_type": "request_consumption", "status": "consumed"}):
        return {"claim_acquired": False, "claim_status": "RECONCILIATION_REQUIRED"}
    return {"claim_acquired": True, "claim_status": ACTIVE}


async def ownership_for(table, plan, execution):
    q = keys(plan)
    lock = await get(table, q["lock"])
    fields = binding(plan, execution)
    if (not lock or lock.get("record_type") != "execution_claim" or lock.get("status") != ACTIVE
            or any(lock.get(k) != v for k, v in fields.items())):
        raise RuntimeError("claim_owner_mismatch")
    row = await get(table, q["owner"])
    if row is None:
        return None
    if (row.get("record_type") != "ownership" or any(row.get(k) != fields[k] for k in
            ("firewall", "firewall_table", "source_ip")) or not isinstance(row.get("ownership"), dict)):
        raise RuntimeError("ownership_scope_mismatch")
    return row["ownership"]


async def record_result(table, plan, execution, outcome):
    q = keys(plan)
    ownership = await ownership_for(table, plan, execution)
    status = outcome.get("status")
    verified = outcome.get("verified") is True
    changed = status in ("BLOCKED", "UNBLOCKED")
    can_release = ((status == "BLOCKED" and plan["action"] == "block_ip" and verified and not ownership)
        or (status == "UNBLOCKED" and plan["action"] == "unblock_ip" and verified and ownership
            and ownership.get("managed") is True and ownership.get("other_active_requests") == 0)
        or (status in ("ALREADY_BLOCKED", "ALREADY_ABSENT", "REJECTED") and outcome.get("mutation_attempted") is False))
    fields = binding(plan, execution)
    state = status if can_release else "RECONCILIATION_REQUIRED"
    if not await add(table, q["result"], {**fields, "record_type": "verification_result",
                     "status": state, "verification": outcome}):
        raise RuntimeError("verification_already_recorded")
    if not can_release:
        return {"status": state, "claim_released": False, "verified": False,
                "reconciliation_required": True, "request_id": plan["request_id"], "outcome": outcome}
    if changed:
        if status == "BLOCKED":
            projection = {"managed": True, "other_active_requests": 0}
            owner_fields = {**fields, "record_type": "ownership", "status": "active", "ownership": projection}
            if not await add(table, q["owner"], owner_fields):
                raise RuntimeError("ownership_exists_reconciliation_required")
        else:
            owner_row = await get(table, q["owner"])
            if not owner_row or owner_row.get("ownership") != ownership:
                raise RuntimeError("ownership_changed_reconciliation_required")
            await delete_row(table=table, row_id=owner_row["id"])
            if await get(table, q["owner"]):
                raise RuntimeError("ownership_removal_unverified")
    await release(table, q["lock"], execution, plan["request_id"])
    return {"status": state, "claim_released": True, "verified": verified,
            "reconciliation_required": False, "request_id": plan["request_id"], "outcome": outcome}


async def main(plan, context, outcome):
    return await record_result(LEDGER, plan, context["execution_id"], outcome)
