# soar-mini-playbooks

A small SOAR-style automation engine in plain Python. An alert arrives as JSON, a playbook defined in `playbooks.json` runs a list of steps against it, and every step is written to an audit log. It is a learning and prototyping project that shows how response automation works: enrichment, ticketing, notification, and a human approval gate before anything destructive.

**Safe by design.** Nothing here touches a real firewall or ticketing system. The "firewall" is a JSON file, tickets are JSON files, and chat notifications are printed unless you opt in with `--live`.

## Actions

| Action | What it does |
|--------|--------------|
| `enrich_ip` | Checks the IP against `known_bad_ips.json` (local list, no network) and stores the result in the context |
| `open_ticket` | Writes `state/tickets/SOC-NNNN.json` and exposes `ticket_id` to later steps |
| `notify` | Slack-compatible webhook message. Dry-run by default. With `--live` and `SOAR_WEBHOOK_URL` set, it posts for real |
| `require_approval` | Stops the playbook until an analyst reruns with `--approve` |
| `block_ip` | Adds the IP to `state/firewall_blocklist.json` (mock firewall). Refuses internal, loopback, link-local and multicast addresses |

Steps can use `{{ alert.field }}` templates, a `when` condition (`equals`, `in`, `true`), and `continue_on_error`.

## Included playbooks

- `malicious-ip-response`: enrich, open ticket, notify, then (for high or critical alerts only) wait for approval and block the source IP.
- `phishing-report-response`: open a ticket and notify. Purging mail and blocking senders stay manual.

## Run it

```bash
python3 soar.py sample_alert.json            # runs up to the approval gate
python3 soar.py sample_alert.json --approve  # analyst approved: blocks in the mock firewall
cat state/audit.log                           # one JSON line per playbook run
python3 -m unittest -v
```

Sample run:

```
Playbook malicious-ip-response: waiting for approval
  - Enrich source IP: {'ip': '203.0.113.45', 'known_bad': True}
  - Open ticket: {'ticket': 'SOC-0001'}
  - Notify SOC channel: {'sent': False, 'reason': 'dry-run (use --live and set SOAR_WEBHOOK_URL)'}
  - Analyst approval to block: stopped: Block 203.0.113.45 on the perimeter firewall?
```

## Writing your own playbook

Add an object to `playbooks.json` with a `trigger_type` that matches the alert's `type` field, then list steps. To add an action, write a function `action_x(params, ctx, opts)` in `soar.py` and register it in `ACTIONS`.

## Design choices

- **Human approval before blocking.** A wrong block can cause an outage, so the destructive step is gated for the high-severity path.
- **Audit log for every run**, including skipped steps and errors, so you can reconstruct what automation did.
- **Guard rails inside actions**, not just in playbooks. `block_ip` refuses private ranges even if a playbook asks for it.
- **Idempotent blocking.** Running twice does not add duplicate rules.

## Limits

This is not a production SOAR. There is no queue, retry, authentication, concurrency control or real integration. To turn the mock actions into real ones, replace the body of `block_ip` and `open_ticket` with API calls to your firewall and ticketing tool and keep the approval gate.

MIT licensed.
