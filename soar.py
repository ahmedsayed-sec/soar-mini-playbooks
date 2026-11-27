#!/usr/bin/env python3
"""soar-mini-playbooks

A tiny SOAR-style engine: an alert comes in as JSON, a playbook (a list of
steps defined in playbooks.json) runs actions against it, and every step is
logged to an audit file.

Actions are safe by default:
  * block_ip       writes to a MOCK firewall file (state/firewall_blocklist.json)
  * open_ticket    writes a ticket JSON file into state/tickets/
  * notify         sends a Slack-compatible webhook only when --live is set
                   and SOAR_WEBHOOK_URL is in the environment; otherwise prints it
  * enrich_ip      looks the IP up in a local list (no network)
  * require_approval  stops destructive steps until an analyst approves with --approve

Everything is standard library, and nothing here touches a real firewall.
"""
import argparse
import ipaddress
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

STATE_DIR = os.environ.get("SOAR_STATE_DIR", "state")
HERE = os.path.dirname(os.path.abspath(__file__))


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lookup(path, ctx):
    """Resolve '{{ alert.src_ip }}' style references against the context."""
    cur = ctx
    for part in path.split("."):
        cur = cur.get(part, "") if isinstance(cur, dict) else ""
    return cur


def render(value, ctx):
    if isinstance(value, str):
        out = value
        while "{{" in out and "}}" in out:
            start, end = out.index("{{"), out.index("}}")
            key = out[start + 2:end].strip()
            out = out[:start] + str(lookup(key, ctx)) + out[end + 2:]
        return out
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    return value


def _load(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _save(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


# ---------------------------------------------------------------- actions

def action_enrich_ip(params, ctx, opts):
    ip = params["ip"]
    bad = set(_load(os.path.join(HERE, "known_bad_ips.json"), []))
    ctx["enrichment"] = {"ip": ip, "known_bad": ip in bad}
    return {"ip": ip, "known_bad": ip in bad}


def action_block_ip(params, ctx, opts):
    ip = params["ip"]
    addr = ipaddress.ip_address(ip)  # raises on garbage
    # Documentation ranges (TEST-NET) are allowed so the demo alert works; real
    # internal, loopback, link-local and multicast space is never blocked.
    doc_nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    in_doc = any(addr in n for n in doc_nets)
    if not in_doc and (addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved):
        raise ValueError(f"refusing to block non-public address {ip}")
    path = os.path.join(STATE_DIR, "firewall_blocklist.json")
    rules = _load(path, [])
    if any(r["ip"] == ip for r in rules):
        return {"ip": ip, "result": "already blocked"}
    rules.append({"ip": ip, "added": utcnow(), "reason": params.get("reason", ""), "ttl_hours": params.get("ttl_hours", 24)})
    _save(path, rules)
    return {"ip": ip, "result": "added to mock firewall"}


def action_open_ticket(params, ctx, opts):
    os.makedirs(os.path.join(STATE_DIR, "tickets"), exist_ok=True)
    existing = len(os.listdir(os.path.join(STATE_DIR, "tickets")))
    ticket_id = f"SOC-{existing + 1:04d}"
    ticket = {
        "id": ticket_id,
        "created": utcnow(),
        "title": params["title"],
        "severity": params.get("severity", "medium"),
        "description": params.get("description", ""),
        "alert_id": ctx["alert"].get("id"),
        "status": "open",
    }
    _save(os.path.join(STATE_DIR, "tickets", ticket_id + ".json"), ticket)
    ctx["ticket_id"] = ticket_id
    return {"ticket": ticket_id}


def action_notify(params, ctx, opts):
    payload = {"text": params["message"]}
    url = os.environ.get("SOAR_WEBHOOK_URL")
    if not opts.get("live") or not url:
        print(f"    [dry-run notify] {payload['text']}")
        return {"sent": False, "reason": "dry-run (use --live and set SOAR_WEBHOOK_URL)"}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return {"sent": True, "status": resp.status}


def action_require_approval(params, ctx, opts):
    if opts.get("approve"):
        return {"approved": True}
    raise PendingApproval(params.get("prompt", "Analyst approval required"))


ACTIONS = {
    "enrich_ip": action_enrich_ip,
    "block_ip": action_block_ip,
    "open_ticket": action_open_ticket,
    "notify": action_notify,
    "require_approval": action_require_approval,
}


class PendingApproval(Exception):
    pass


# ----------------------------------------------------------------- engine

def condition_ok(cond, ctx):
    """Supports {'field': 'alert.severity', 'in': [...]} and {'field': ..., 'equals': ...}."""
    if not cond:
        return True
    val = lookup(cond["field"], ctx)
    if "equals" in cond:
        return val == cond["equals"]
    if "in" in cond:
        return val in cond["in"]
    if "true" in cond:
        return bool(val)
    return True


def run_playbook(playbook, alert, opts=None):
    opts = opts or {}
    ctx = {"alert": alert}
    audit = []
    status = "completed"
    for step in playbook["steps"]:
        entry = {"time": utcnow(), "step": step["name"], "action": step["action"]}
        if not condition_ok(step.get("when"), ctx):
            entry["result"] = "skipped (condition not met)"
            audit.append(entry)
            continue
        try:
            params = render(step.get("params", {}), ctx)
            entry["result"] = ACTIONS[step["action"]](params, ctx, opts)
        except PendingApproval as exc:
            entry["result"] = f"stopped: {exc}"
            audit.append(entry)
            status = "waiting for approval"
            break
        except Exception as exc:
            entry["error"] = str(exc)
            audit.append(entry)
            status = "failed"
            if not step.get("continue_on_error"):
                break
            continue
        audit.append(entry)
    return {"playbook": playbook["name"], "alert_id": alert.get("id"), "status": status, "audit": audit}


def write_audit(result):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, "audit.log"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(result) + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description="Run a SOAR-style playbook against an alert JSON file.")
    p.add_argument("alert", help="alert JSON file")
    p.add_argument("--playbooks", default=os.path.join(HERE, "playbooks.json"))
    p.add_argument("--playbook", help="playbook name (default: match on alert 'type')")
    p.add_argument("--approve", action="store_true", help="approve steps that require analyst approval")
    p.add_argument("--live", action="store_true", help="really send webhooks (needs SOAR_WEBHOOK_URL)")
    args = p.parse_args(argv)

    alert = _load(args.alert, None)
    if alert is None:
        print("Could not read alert file.", file=sys.stderr)
        return 2
    books = {b["name"]: b for b in _load(args.playbooks, {"playbooks": []})["playbooks"]}
    name = args.playbook or next((b["name"] for b in books.values() if b.get("trigger_type") == alert.get("type")), None)
    if name not in books:
        print(f"No playbook for alert type {alert.get('type')!r}.", file=sys.stderr)
        return 2
    result = run_playbook(books[name], alert, {"approve": args.approve, "live": args.live})
    write_audit(result)
    print(f"Playbook {result['playbook']}: {result['status']}")
    for e in result["audit"]:
        print(f"  - {e['step']}: {e.get('error') or e['result']}")
    return 0 if result["status"] in ("completed", "waiting for approval") else 1


if __name__ == "__main__":
    sys.exit(main())
