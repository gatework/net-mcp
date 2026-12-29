"""Check the collection and evidence chain against a live loopback fixture."""

ACTIONS = {"current", "refresh", "collections", "members", "model", "reproject"}


def verify_replay(client, module, device, table, commands, probe, *, empty=False):
    def require(ok, message):
        if not ok:
            raise RuntimeError(f"{module} replay: {message}")

    def call(action, **args):
        doc = client.call(f"{module}_{action}", args)
        require(doc["schema"] == "gatework.operation.v2" and doc["operation"] == f"{module}.{action}"
                and doc["result_version"] == 1 and doc["request_id"] and doc["status"] == "ok",
                f"{action} returned {doc['status']} {doc['issues']}")
        result = doc["result"]
        require(result["module"] == module and result["environment"] == "lab", f"{action} changed scope")
        return result, doc["evidence"]

    if empty:
        doc = client.call(f"{module}_collections", {"limit": 1})
        require(doc["status"] == "partial"
                and any(issue["code"] == "collection_unavailable" for issue in doc["issues"]),
                "missing evidence was not reported")
        existing = {"collections": []}
    else:
        existing, _ = call("collections", limit=1)
    before = commands()
    published, evidence = call("refresh", select=["id=" + device])
    collection = published["collection_id"]
    require(collection and evidence == [collection] and
            all(item["collection_id"] != collection for item in existing["collections"]),
            "refresh did not publish fresh evidence")
    after = commands()
    require(after.count(probe) == before.count(probe) + 1, "expected one fresh device read")

    batches, _ = call("collections", limit=1)
    latest, = batches["collections"]
    require(latest["collection_id"] == collection and latest["members"] == 1 and latest["failed"] == 0,
            "latest batch does not match the refresh")
    members, evidence = call("members", collection_id=collection)
    member, = members["members"]
    key = member["device_key"]
    require(members["collection_id"] == collection and evidence == [collection] and key and
            member["device_id"] == device and member["source"] == "collected" and not member.get("failure"),
            "missing selected device or fresh receipt")

    current, evidence = call("current", device_key=key)
    require(current["rows"] and collection in evidence and
            all(v["device_key"] == key and v["attempt_id"] == collection for v in current["rows"]),
            "current scope or last attempt changed")
    model, evidence = call("model", collection_id=collection, device_key=key, table=table, limit=1)
    require(model["collection_id"] == collection and model["device_key"] == key and
            model["table"] == table and model["source"] == "collected", "model changed scope or source")
    observations = model["observations"]
    ids = [obs["observation_id"] for obs in observations]
    require(0 < len(ids) <= member["observations"] and len(set(ids)) == len(ids) and
            all(obs["source"] == "collected" and obs["observed_at"] for obs in observations) and
            all(ids) and evidence == [collection, *ids], "model lacks matching command evidence")
    require(model["total"] > 0 and model["offset"] == 0 and model["limit"] == 1 and
            model.get("next_offset") == (1 if model["total"] > 1 else None), "invalid model page")
    row, = model["rows"]
    if "observation_id" in row:
        require(row["observation_id"] in ids, "row detached from model evidence")
    if module in {"fabric", "wireless"}:
        rebuilt = client.call(f"{module}_reproject", {"collection_id": collection, "device_key": key, "limit": 1})
        page = rebuilt["result"]
        require(rebuilt["status"] in {"ok", "partial"} and page["collection_id"] == collection and
                page["device_key"] == key and page["parser_version"] and page["total"] > 0 and
                len(page["rows"]) == 1 and page["observations"] and
                rebuilt["evidence"] == [collection, *[o["observation_id"] for o in page["observations"]]],
                f"missing reprojected evidence: {rebuilt['issues']}")
    require(commands() == after, "offline replay contacted the fixture")
    print(f"{module}: fresh single-device batch and pinned {table} evidence verified", flush=True)
    return row
