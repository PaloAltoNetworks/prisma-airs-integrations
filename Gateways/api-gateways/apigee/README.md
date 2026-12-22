# Prisma AIRS for Apigee X

Prisma AIRS scanning for AI traffic through Apigee X: LLM APIs (Gemini and Claude on Vertex AI, the OpenAI-compatible endpoint, Anthropic) and MCP over JSON-RPC, on the request and the reply.

| Version | Folder | Status | Use it for |
|---|---|---|---|
| v3.2.1 | [`sharedflow-v3/`](sharedflow-v3/) | Current: gets every change | New deployments. The `PANW-AIRS` SharedFlow, called by FlowCallout from any proxy or from the environment's flow hooks, with a deploy script, two example proxies and an offline unit suite |
| V2 | [`sharedflow/`](sharedflow/) | Frozen: no more code changes, not even security fixes | Existing V2 deployments, until they move to v3. Its docs now say where its code differs from what they claimed. It shows the Prisma AIRS key in Apigee's Debug view: [what to do](#v2-and-v1-the-prisma-airs-key-in-apigee-debug-a25) |

- **Start here:** [sharedflow-v3/README.md](sharedflow-v3/README.md).
- **Moving from V2:** [sharedflow-v3/MIGRATION.md](sharedflow-v3/MIGRATION.md), with every change and the known defects of V2 and V1 (findings A01 to A39).
- **What changed, version by version:** [CHANGELOG.md](CHANGELOG.md).
- **What was measured, and where:** [sharedflow-v3/VERIFICATION.md](sharedflow-v3/VERIFICATION.md).

## Versions and updates

- **Only the newest version gets changes, including security fixes.** When a new version is released, the one before it gets no more changes. A new major version goes in a folder of its own beside the old one, as v3 did beside V2; a new minor version replaces the folder's contents, and the one before stays in this repository's history.
- **A new version can change behaviour,** and nothing changes in your deployment until you deploy it yourself. [CHANGELOG.md](CHANGELOG.md) lists each version's changes you'll notice and its security fixes; [MIGRATION.md](sharedflow-v3/MIGRATION.md) lists every change and says how to move.
- **To hear about new versions,** subscribe to the changelog's feed, which is meant to change only when a version is released: https://github.com/PaloAltoNetworks/prisma-airs-integrations/commits/main/Gateways/api-gateways/apigee/CHANGELOG.md.atom

## V2 and V1: the Prisma AIRS key in Apigee Debug (A25)

V2 and V1 both show the Prisma AIRS key in clear text in Apigee's Debug view, to anyone who can start a Debug session on a proxy that uses them or open a recorded one, and so does any Debug data they download (measured on each). Neither gets a fix. v3 holds the key only in `private.` variables, which Debug doesn't show (measured).

- **V2** reads the key into the flow variable `airs.token` and sends it as the header `x-pan-token` on the ServiceCallout message `airsScanRequest`. The Cloud Run pipeline in this repository's `Google/cloudrun/flow/` deploys the SharedFlow as it was before V2, which holds the key under the same names.
- **V1**, the single-bundle proxy in `Google/apigee/` (copied by the Cloud Run pipeline in `Google/cloudrun/proxy/`), reads the key into a `private.` variable, which Debug hides, but sets it as the header `X-Pan-Token` on the messages `airs.request` and `airs.scan.response.request`, whose names don't start with `private.`. Debug shows it there, once for the prompt's scan and once for the reply's.

Until you move to v3, in each environment that runs V2 or V1:

1. **Mask the key's names in Debug,** with the block for your version. Its first call adds the names to the environment's Debug mask, after any names already there, and leaves the mask's other entries as they are; running it again changes nothing. Its second call shows the mask, so you can check. Then wait 5 minutes before you rely on the mask. All of this was measured on 11 December 2026: a Debug session started right after the change still showed the key, and sessions started 5 minutes after it showed it nowhere, for V2 and for V1.

   V2:

   ```bash
   ORG=your-gcp-project-id; ENV=your-environment
   MASK="https://apigee.googleapis.com/v1/organizations/$ORG/environments/$ENV/debugmask"
   curl -sS -X PATCH "$MASK?updateMask=variables" \
     -H @<(printf 'Authorization: Bearer %s\n' "$(gcloud auth print-access-token)") \
     -H 'Content-Type: application/json' \
     --data '{"variables": ["airs.token", "airsScanRequest.header.x-pan-token"]}'
   curl -sS "$MASK" -H @<(printf 'Authorization: Bearer %s\n' "$(gcloud auth print-access-token)")
   ```

   V1:

   ```bash
   ORG=your-gcp-project-id; ENV=your-environment
   MASK="https://apigee.googleapis.com/v1/organizations/$ORG/environments/$ENV/debugmask"
   curl -sS -X PATCH "$MASK?updateMask=variables" \
     -H @<(printf 'Authorization: Bearer %s\n' "$(gcloud auth print-access-token)") \
     -H 'Content-Type: application/json' \
     --data '{"variables": ["airs.request.header.X-Pan-Token", "airs.scan.response.request.header.X-Pan-Token"]}'
   curl -sS "$MASK" -H @<(printf 'Authorization: Bearer %s\n' "$(gcloud auth print-access-token)")
   ```

   With data residency, use your Apigee API host in place of `apigee.googleapis.com`. The access token goes to curl through a file descriptor, not its command line.
2. **Rotate the key** once the mask is in effect. A Debug session started before that can still show values, so let any such session end first (10 minutes at most). Also turn on **Mask values** for the config map, in the [Apigee console](https://console.cloud.google.com/apigee/environments) under your environment's **Key value maps**: until you do, the console and the API show the map's values to anyone who may read its entries. Your proxies read the real values either way. Then issue a new Prisma AIRS API key in Strata Cloud Manager and put it where your version reads it:
   - **V2:** the entry `airs_token` of the config map `airs-config` (unless you renamed it).
   - **V1:** the entry of the config map `private` that the `KVM-GetConfig` policy in your deployed revision names: `prisma.airs.token`, or `airs.token` in copies from before 11 March 2026 and in this repository's `vertex-simple.zip`. Change the entry yourself, not with V1's `deploy.sh`: that script now writes `airs.token`, while the proxy it deploys reads `prisma.airs.token`.
   - **A Cloud Run pipeline in `Google/cloudrun/`:** a new version of the Secret Manager secret `airs-api-token`. Then run the pipeline again, or both if you use both: they share this secret. Don't write the config map yourself: each run overwrites it with that secret, so a later run would bring the old key back. A run also deploys the pipeline's bundles again, over any change made only in Apigee.

   Wait 5 minutes, the time each version caches the map, so that every request uses the new key. Then revoke the old key, and delete every Debug session started before the mask was in effect, and any copy someone downloaded.
3. **Limit who can start Debug sessions, and who can open recorded ones,** to the people who need them. These are two permissions, `apigee.tracesessions.create` and `apigee.tracesessions.get`, and a read-only role can hold the second.
4. **Move to v3.** From V2, read [MIGRATION.md](sharedflow-v3/MIGRATION.md) first: v3 keeps V2's SharedFlow name and FlowCallout parameters, but its defaults are stricter and some answers change. From V1, start with [v3's README](sharedflow-v3/README.md): v3 replaces V1's proxy with the `PANW-AIRS` SharedFlow and example proxies. If a Cloud Run pipeline deployed your version, disable its Cloud Build trigger before you move: a later run would deploy the old bundles again, and `flow/`'s SharedFlow has the same name as v3's, `PANW-AIRS`.

## V2 and V1: their proxies don't check who is calling

As shipped, these proxies have no policy that checks a client credential, and each calls Vertex AI with its service account: V1's `vertex-simple`, V2's example `vertex-airs-sync`, the experimental stream proxy in this repository's `Google/apigee/sharedflow/experimental/`, and the proxies the two Cloud Run pipelines in `Google/cloudrun/` deploy. So anyone who can reach one can call models with that account. On V1 this was measured on 11 December 2026: a request with no credential got the model's answer. For the others it comes from reading their policies. None of them gets a fix.

**Moving to v3 doesn't close this:** v3's `deploy.sh` leaves these proxies deployed, as they are. So undeploy each one, or put a check of your own first in it, for example a VerifyAPIKey policy at the start of the ProxyEndpoint's request PreFlow.

If a Cloud Run pipeline deployed the proxy, each run deploys the pipeline's bundle again:

- **To keep the proxy,** add the check to your copy of its bundle, `Google/cloudrun/flow/bundles/vertex-airs-sync/` or `Google/cloudrun/proxy/bundles/vertex-simple/`, and run the pipeline.
- **To take it down,** disable the pipeline's Cloud Build trigger first, then undeploy the proxy. Otherwise the next run deploys it again.

v3's example proxies verify an API key since v3.2. If you deployed the LLM example from v3.0 or v3.1, redeploy it with v3.2's `deploy.sh`, or undeploy `airs-llm-guard`.

## Retired

- **V1, the single-bundle Vertex AI proxy** (`apiproxy/`, `vertex-simple.zip`, and this folder's `deploy.sh`, `example.env` and `ARCHITECTURE.md`). v3 scans everything V1 scanned, without its defects (A33 to A35 and A37). It stays in this repository's history.
- **V2's experimental per-event stream proxy** (`sharedflow/experimental/`). It failed open when a scan errored, ignored the configured Prisma AIRS region, and never scanned a last stretch of under 200 characters when the stream ended without `finishReason: STOP` (A36). v3 turns streaming off on the way to the model and scans the whole reply. It stays in this repository's history.
