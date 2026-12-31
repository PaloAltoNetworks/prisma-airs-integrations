# Google Cloud Integrations for Prisma AIRS

Integrations between Google Cloud services and Palo Alto Networks Prisma AI Runtime Security (AIRS).

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Available Integrations

| Integration | Description | Documentation |
|-------------|-------------|---------------|
| **Apigee** (legacy) | V1, an API proxy with dual-layer security scanning for Vertex AI models, and the V2 SharedFlow; both superseded by [v3](../Gateways/api-gateways/apigee/sharedflow-v3/) and frozen | [apigee/](apigee/) |

## Prerequisites

- Google Cloud Platform account
- Prisma AIRS license and API key from Strata Cloud Manager
- Configured Security Profile in Strata Cloud Manager
- Appropriate GCP IAM permissions

## Resources

- [Prisma AIRS Documentation](https://pan.dev/airs/)
- [Apigee Documentation](https://cloud.google.com/apigee/docs)
