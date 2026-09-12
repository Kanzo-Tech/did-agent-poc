# did-agent-poc

Experimental proof of concept for the `did:agent` decentralized identifier method, designed to represent and resolve the identities of autonomous software agents.

The project defines a controller-mediated identity model in which an agent has its own decentralized identifier and cryptographic material, while an external organization or service retains responsibility for its identity lifecycle.

This implementation is an experimental prototype and is not intended for production use.

## Scope

The proof of concept includes:

- An experimental `did:agent` identifier syntax.
- Cryptographic provisioning utilities for controllers and agents.
- DID Documents containing real P-256 public keys.
- A controller-managed agent registry.
- A deterministic `did:agent` resolution algorithm.
- A command-line resolver.
- An HTTP resolution endpoint.
- Automated tests for provisioning, validation and resolution.
- Issuance and verification of agent Verifiable Credentials secured with JOSE/JWS and ES256.


## Demonstration model

The demonstration uses two repositories:

- [`Kanzo-Tech/did-agent-poc`](https://github.com/Kanzo-Tech/did-agent-poc) contains the method implementation, the resolver and the controller identity.
- [`Kanzo-Tech/did-agent-demo-identities`](https://github.com/Kanzo-Tech/did-agent-demo-identities) contains the public identity resources associated with the demonstration agent.

The controller is identified by:

```text
did:web:raw.githubusercontent.com:Kanzo-Tech:did-agent-poc:main:demo:controller
```

The demonstration agent is identified by:

```text
did:agent:web:raw.githubusercontent.com:Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01
```

The identifier embeds the method-specific identifier of the controller and appends the local identifier of the agent, `planner-01`.

## Resolution process

Resolution follows these steps:

1. Validate and parse the requested `did:agent`.
2. Extract the agent identifier and reconstruct the controller's `did:web`.
3. Resolve the controller DID Document according to the `did:web` transformation rules.
4. Locate the controller's `AgentRegistryService`.
5. Retrieve the agent registry declared by that service.
6. Find the entry associated with the requested agent.
7. Check its lifecycle and deactivation metadata.
8. Retrieve the versioned agent DID Document.
9. Validate the document identifier and controller relationship.
10. Return a DID Resolution Result containing the document and its metadata.

For the demonstration agent, the controller DID Document resolves to:

```text
https://raw.githubusercontent.com/Kanzo-Tech/did-agent-poc/main/demo/controller/did.json
```

That document declares an `AgentRegistryService` whose registry contains the immutable location of the agent DID Document.

## Cryptographic model

The controller and the agent have independent P-256 key pairs using the `ES256` algorithm.

Public keys are represented as JWK objects inside their corresponding DID Documents. The associated public PEM files are also included to support validation and inspection.

Private keys are:

- Encrypted when generated.
- Stored separately from public identity resources.
- Excluded from version control.
- Never published in either repository.

The current resolver validates the identity and controller relationships declared by the documents. Signing the registry or the DID Documents themselves is not part of this initial proof of concept.

## Agent services

The `planner-01` DID Document declares three service categories:

- `AgentInteractionService`, describing how an external system could invoke the agent.
- `AgentCredentialService`, providing the location of its credential index.
- `AgentContractService`, providing the location of its contract summary.

These endpoints are public demonstration descriptors. They do not represent production agent services.

## Verifiable Credentials

The demonstration includes two Verifiable Credentials issued by the controller for `planner-01`:

- `AgentRegistrationCredential` asserts that the agent is registered under the controller, uses the `basic` profile and has an active registration status.
- `AgentCapabilityCredential` asserts that the agent is authorized for the demonstration task-planning capability through its interaction service.

The credentials conform to the Verifiable Credentials Data Model v2.0 and are secured as compact JWS documents using `ES256`. The protected `kid` header identifies the controller verification method authorized through `assertionMethod`.

Each credential is published in two forms:

- A readable unsecured JSON representation used to inspect its claims.
- An `application/vc+jwt` representation cryptographically signed by the controller.

The corresponding private key is never included in either public repository.

## Local setup

Python 3.13 is used for the reference implementation.

Create and activate a virtual environment from Git Bash on Windows:

```bash
python -m venv .venv
source .venv/Scripts/activate
```

Install the development dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

## Run the tests

```bash
python -m pytest -v
```

The test suite covers configuration, cryptographic generation, DID Document construction, provisioning, validation, registry generation, HTTP retrieval, API behavior and `did:agent` resolution.

## Resolve an identifier from the CLI

```bash
PYTHONPATH=src python -m did_agent.cli resolve \
  --did "did:agent:web:raw.githubusercontent.com:Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
```

A successful execution returns a DID Resolution Result:

```json
{
  "didResolutionMetadata": {
    "contentType": "application/did+ld+json"
  },
  "didDocument": {
    "id": "did:agent:web:raw.githubusercontent.com:Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
  },
  "didDocumentMetadata": {
    "created": "2026-09-12T11:30:59Z",
    "updated": "2026-09-12T11:30:59Z",
    "versionId": "c9acb2f856281156bdcdb72ff618fb3b331bdd76",
    "deactivated": false
  }
}
```

The actual response contains the complete agent DID Document.

## Run the resolution API

Start the development server:

```bash
PYTHONPATH=src python -m uvicorn did_agent.main:app \
  --host 0.0.0.0 \
  --port 8000
```

The health endpoint is available at:

```text
http://localhost:8000/health
```

The OpenAPI interface is available at:

```text
http://localhost:8000/docs
```

The demonstration identifier can be resolved through:

```text
GET /1.0/identifiers/did:agent:web:raw.githubusercontent.com:Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01
```

Example:

```bash
curl "http://localhost:8000/1.0/identifiers/did:agent:web:raw.githubusercontent.com:Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
```

## Run with Docker

Build and start the resolver API:

```bash
docker compose up --build -d
```

Check the service status:

```bash
docker compose ps
```

The health endpoint will be available at:

```text
http://localhost:8000/health
```

The OpenAPI interface will be available at:

```text
http://localhost:8000/docs
```

Stop the service with:

```bash
docker compose down
```

## Provisioning utilities

Generate a controller identity:

```bash
PYTHONPATH=src python -m did_agent.cli provision-controller
```

Generate an agent identity:

```bash
PYTHONPATH=src python -m did_agent.cli provision-agent \
  --agent-id planner-01 \
  --identity-repository ../did-agent-demo-identities
```

Issue the two demonstration credentials:

```bash
PYTHONPATH=src python -m did_agent.cli provision-credentials \
  --agent-id planner-01 \
  --identity-repository ../did-agent-demo-identities
```

The command uses the existing encrypted controller private key, validates its correspondence with the published public key, signs both credentials and updates the agent credential index.

Verify a signed credential:

```bash
PYTHONPATH=src python -m did_agent.cli verify-credential \
  --credential ../did-agent-demo-identities/agents/planner-01/credentials/agent-registration.vc.jwt
```

Verification uses the public JWK contained in the controller DID Document and checks that the selected verification method is authorized through `assertionMethod`.

Provisioning commands do not overwrite existing identity artifacts. Private-key passwords are requested interactively and must contain at least 16 characters.

## Repository structure

```text
did-agent-poc/
├── demo/
│   └── controller/
│       ├── controller-public.pem
│       ├── did.json
│       └── registry.json
├── src/
│   └── did_agent/
│       ├── cli.py
│       ├── config.py
│       ├── crypto.py
│       ├── documents.py
│       ├── http_fetcher.py
│       ├── main.py
│       ├── provisioning.py
│       ├── registry.py
│       ├── resolver.py
│       ├── credential_provisioning.py
│       ├── credential_verification.py
│       ├── credentials.py
│       └── validation.py
├── tests/
├── Dockerfile
├── compose.yaml
├── requirements.txt
├── requirements-dev.txt
└── pyproject.toml
```

## Limitations

This proof of concept uses GitHub raw content as a simple public publication mechanism. It does not currently provide:

- Signed registry entries.
- DID Document update transactions.
- Revocation registries for Verifiable Credentials.
- X.509 certificate-chain validation.
- Protection for a publicly exposed resolver against arbitrary outbound targets.
- High-availability or production persistence mechanisms.

These aspects require additional trust, governance and operational controls before the method can be used in production environments.