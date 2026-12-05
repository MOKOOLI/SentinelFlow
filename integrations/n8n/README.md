# n8n → SentinelFlow signed webhook bridge

This integration uses n8n as the workflow/orchestration layer and SentinelFlow as the governed ticket-triage and human-review service. It is provider-neutral: an n8n workflow can receive events from a CRM/helpdesk trigger, normalize the fields, sign the exact JSON body, and forward it to SentinelFlow.

## Current scope

- Inbound event delivery from n8n to `POST /v1/webhooks/tickets`.
- HMAC-SHA256 signing with a 5-minute timestamp tolerance.
- Event ID idempotency backed by Neon.
- SentinelFlow returns triage/workflow output and an explicit human-review gate.
- No automatic customer reply is sent. The workflow must not add an outbound email, SMS, WhatsApp, or CRM-send node after the gateway unless a separate, approved human decision system is implemented.

This repository now includes an importable synthetic-demo workflow at [`workflows/sentinelflow-signed-ticket-intake.json`](workflows/sentinelflow-signed-ticket-intake.json). Import it in n8n using **Workflows → Import from File**. It starts inactive and uses a Manual Trigger plus synthetic ticket data; it does not connect to a real CRM or send customer messages. This is still not a live n8n connection: a reachable n8n instance and secure runtime configuration are required.

## 1. Import and configure the demo workflow

1. Download `workflows/sentinelflow-signed-ticket-intake.json` from this repository.
2. In n8n, choose **Workflows → Import from File** and select the JSON file.
3. Keep the workflow inactive until the environment variables below are configured.
4. Configure the n8n runtime secrets, restart n8n if required, and run the Manual Trigger once with the synthetic ticket.
5. Confirm the final node is **Internal human-review handoff** and that the gateway response contains `human_review_required: true` and `can_send_automatically: false`.

The workflow creates a fresh event ID for each execution, signs the exact serialized body, and routes missing governance flags to a blocked operator path. Replace the Manual Trigger and synthetic Set node only after the pilot security prerequisites are complete.

## 2. Configure n8n runtime secrets

For self-hosted n8n, inject these through the deployment's secret manager/environment configuration (never hard-code them in a workflow):

- `SENTINELFLOW_WEBHOOK_URL` — full HTTPS URL ending in `/v1/webhooks/tickets`.
- `SENTINELFLOW_WEBHOOK_SECRET` — same random secret configured on the SentinelFlow gateway.

The Code node example below uses Node's built-in `crypto` module and environment access. On self-hosted n8n, allow the built-in module with `NODE_FUNCTION_ALLOW_BUILTIN=crypto` and permit environment access in Code nodes using `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` only if your deployment policy allows it. Restart n8n after changing runtime configuration. If your hosted n8n plan blocks these capabilities, use a dedicated signing microservice or n8n's credential-backed cryptographic node instead; do not paste secrets into workflow fields.

## 3. Suggested workflow nodes

1. **Trigger** — CRM/helpdesk trigger or Webhook node.
2. **Normalize ticket** — Edit Fields/Set node. Produce exactly these fields:
   - `ticket_id` (string)
   - `customer` (string; use a synthetic value during testing)
   - `channel` (string)
   - `subject` (string)
   - `message` (string)
   - `status` (`Open`, `Approved`, or `Escalated`; normally `Open`)
   - `event_id` (unique stable event identifier from the source system; do not reuse it for a changed payload)
3. **Sign request** — Code node using the code below.
4. **Forward to SentinelFlow** — HTTP Request node configured as described below.
5. **Human review route** — route the returned draft to a human approval queue. Do not send it to the customer automatically.

## 4. Code node: sign the exact request body

Set the Code node to **Run Once for Each Item**. This example expects the normalized fields in the incoming item. The body string generated here must be the exact body sent by the HTTP Request node.

```javascript
const crypto = require('crypto');
const item = $input.item.json;
const payload = {
  ticket_id: String(item.ticket_id ?? ''),
  customer: String(item.customer ?? ''),
  channel: String(item.channel ?? ''),
  subject: String(item.subject ?? ''),
  message: String(item.message ?? ''),
  status: String(item.status ?? 'Open'),
};
if (!item.event_id || !/^[A-Za-z0-9._:-]{1,128}$/.test(String(item.event_id))) {
  throw new Error('A stable event_id (1–128 safe characters) is required');
}
const secret = $env.SENTINELFLOW_WEBHOOK_SECRET;
if (!secret) throw new Error('SENTINELFLOW_WEBHOOK_SECRET is not configured');
const timestamp = Math.floor(Date.now() / 1000).toString();
const eventId = String(item.event_id);
const body = JSON.stringify(payload);
const signed = `${timestamp}.${eventId}.${body}`;
const digest = crypto.createHmac('sha256', secret).update(signed, 'utf8').digest('hex');
return {
  json: {
    body,
    timestamp,
    eventId,
    signature: `sha256=${digest}`,
  },
};
```

## 5. HTTP Request node

- Method: `POST`
- URL: `={{ $env.SENTINELFLOW_WEBHOOK_URL }}`
- Send Headers: enabled
- `Content-Type`: `application/json`
- `X-SentinelFlow-Event-Id`: `={{ $json.eventId }}`
- `X-SentinelFlow-Timestamp`: `={{ $json.timestamp }}`
- `X-SentinelFlow-Signature`: `={{ $json.signature }}`
- Send Body: enabled
- Body Content Type: Raw
- Content Type: `application/json`
- Body: `={{ $json.body }}`
- Response: include status and headers if your n8n version exposes that option.

**Important:** use Raw body and forward `$json.body` unchanged. Rebuilding/re-serializing the JSON after signing changes the bytes and invalidates the HMAC signature.

## 6. Response handling

- `202`: accepted; inspect `governance.human_review_required` and `governance.can_send_automatically`.
- `409`: event is already processing or the event ID conflicts with a different payload. Retry later only when the response indicates processing; never change payload while reusing an event ID.
- `401`: signature invalid/expired; check timestamp, exact raw body, secret parity, and clock synchronization.
- `503`: signing secret or persistent idempotency storage is not configured/available.
- Duplicate replay: accepted with `duplicate: true`; do not create a second ticket action.

Route the result to an internal human review task. Preserve the rule that `can_send_automatically` must remain false. If the gateway response does not contain the mandatory human-review flags, stop the workflow and alert an operator.

## 7. Safe rollout

1. Start with synthetic tickets only.
2. Verify a signed delivery and a duplicate replay using the SentinelFlow smoke client.
3. Run the same test from n8n and confirm the gateway returns `202` and the governance flags.
4. Test failure paths (bad signature, expired timestamp, duplicate ID with changed body, Neon unavailable).
5. Only then connect a real source system, after access control, tenant isolation, retention, rate limiting, and security review are complete.

Do not store raw ticket messages in n8n execution history longer than necessary. Configure execution-data pruning and restrict workflow access. Never expose signing secrets in logs or workflow exports.
