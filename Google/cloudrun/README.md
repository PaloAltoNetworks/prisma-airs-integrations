# Google Cloud Run — AIRS-on-Apigee provisioning pipelines

> **The bundles these pipelines deploy are superseded by [v3](../../Gateways/api-gateways/apigee/sharedflow-v3/) and frozen: their code gets no more changes, not even security fixes.** `flow/` deploys the `PANW-AIRS` SharedFlow as it was before V2 (May 2026), and `proxy/` a copy of V1. Before you move to v3, disable their Cloud Build triggers: a later run would deploy the old bundles again, and `flow/`'s SharedFlow has the same name as v3's.
>
> **Security (A25):** V2 and V1 show the Prisma AIRS key in Apigee's Debug view, and these pipelines' bundles hold the key under the same names. Until you move to v3, mask it in Debug, rotate the key and limit who can start or open Debug sessions: [what to do](../../Gateways/api-gateways/apigee/README.md#v2-and-v1-the-prisma-airs-key-in-apigee-debug-a25). Rotate it in Secret Manager (a new version of `airs-api-token`), then run the pipeline again: each run overwrites the config map with that secret. The `flow/` and `proxy/` pipelines share the secret, so if you use both, run both.
>
> **Security (callers):** The proxies these pipelines deploy don't check who is calling, so anyone who can reach one can call Vertex AI with its service account: [what to do](../../Gateways/api-gateways/apigee/README.md#v2-and-v1-their-proxies-dont-check-who-is-calling). Each run deploys the proxy's bundle again, over any change made only in Apigee. So add a check to the bundle itself, or disable the pipeline's Cloud Build trigger before you undeploy the proxy.

Git-push-driven, **Cloud Build → Cloud Run Job** automation that provisions the
Prisma AIRS + Vertex AI on Apigee X reference patterns end to end (enable APIs,
create the Vertex service account + IAM bindings, configure the encrypted KVM,
import + deploy the Apigee bundles). The sibling [`../apigee`](../apigee) folder
holds the **manual** bundles + deploy scripts; this folder automates deploying
them with no manual `gcloud`/`curl` steps.

Two self-contained pipelines — clone the repo and run whichever fits:

| Folder | Pattern | Best for |
|--------|---------|----------|
| [`flow/`](flow) | **SharedFlow** — reusable `PANW-AIRS` flow + thin `vertex-airs-sync` proxy | Many proxies/LLMs sharing one AIRS posture |
| [`proxy/`](proxy) | **Monolithic** — self-contained `vertex-simple` (scan + DLP masking baked in) | A single LLM proxy; simplest footprint |

Both: scan prompt + response via the AIRS sync API, return a graceful block on
malicious content (prompt never reaches Vertex), support DLP masking when the
AIRS profile enables it, and call Vertex as a dedicated service account (with
the Apigee `tokenCreator` binding wired automatically).

## Self-contained by design

Each pipeline carries its **own copy** of the Apigee bundles under its
`bundles/` folder, rather than referencing the canonical bundles in
[`../apigee`](../apigee):

- `flow/bundles/` ↔ `../apigee/sharedflow/` (`PANW-AIRS`, `vertex-airs-sync`)
- `proxy/bundles/vertex-simple/` ↔ `../apigee/apiproxy/`

This is deliberate: it keeps each pipeline a complete **clone-and-run** unit and
lets the Docker build context be the pipeline folder only (no reaching across
the repo). The trade-off is that each bundle exists in two places — when you
change a canonical bundle in `../apigee`, update the matching copy here.

## Quick start

```bash
cd flow      # or: cd proxy
cat README.md
./setup/bootstrap.sh --project=YOUR_PROJECT_ID --region=us-central1
```

Each pipeline gets its own Cloud Build trigger pointed at that folder's
`cloudbuild.yaml` (e.g. `--build-config=Google/cloudrun/flow/cloudbuild.yaml`).
The GitHub-App connection is 1st-gen, so triggers are created with
`--region=global` while resources deploy to `_REGION` (default `us-central1`).
See each folder's README for the full bootstrap → trigger → push flow.

## Prerequisites

An Apigee X org (evaluation is fine), a Prisma AIRS API token + security
profile, and an account with Owner (or equivalent) on the GCP project to run
the one-time `bootstrap.sh`. The Vertex service account and its IAM bindings are
created by the pipeline.
