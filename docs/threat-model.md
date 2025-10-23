
# ARO‑RP Threat Model — Microsoft SDL + OWASP

> **Version:** 2025‑10‑17
> **System under design (SUD):** Azure Red Hat OpenShift **Resource Provider** (ARO‑RP)
> **Method:** Microsoft SDL Threat Modeling + OWASP Threat Modeling Cheat Sheet (4Q: *What are we working on? What can go wrong? What are we going to do about it? Did we do a good enough job?*)

## Table of Contents

- [1. System Overview & Scope](#1-system-overview--scope)
  - [1.1 Trust Zones & Boundaries](#11-trust-zones--boundaries)
  - [1.2 Assets](#12-assets)
- [2. Shared Responsibility Model](#2-shared-responsibility-model)
- [3. Managed Services & APIs (ARM RP Contract)](#3-managed-services--apis-arm-rp-contract)
- [4. Multi‑tenant & Identity Federation](#4-multi‑tenant--identity-federation)
- [5. Dynamic Infrastructure: IaC, Containers, Runners](#5-dynamic-infrastructure-iac-containers-runners)
- [6. Threats (STRIDE) & Mitigations](#6-threats-stride--mitigations)
- [7. Prescriptive Security Controls (enforcement)](#7-prescriptive-security-controls-enforcement)
  - [7.1 Branch & Commit Policy (GitHub)](#71-branch--commit-policy-github)
  - [7.2 CI/CD (Azure Pipelines) — deny write on PR](#72-cicd-azure-pipelines--deny-write-on-pr)
  - [7.3 LLM / MCP Policy (contributor tooling)](#73-llm--mcp-policy-contributor-tooling)
  - [7.4 Crypto Baseline (transport & SSH)](#74-crypto-baseline-transport--ssh)
  - [7.5 Pre‑commit hooks (local + CI reuse)](#75-pre‑commit-hooks-local--ci-reuse)
  - [7.6 FLOSS / OpenSSF Best Practices (Passing)](#76-floss--openssf-best-practices-passing)
- [8. Data Flow Diagrams (Mermaid)](#8-data-flow-diagrams-mermaid)
  - [8.1 Main DFD — High Level](#81-main-dfd--high-level)
  - [8.2 DFD — CI/CD (GitHub → Azure Pipelines)](#82-dfd--cicd-github--azure-pipelines)
  - [8.4 DFD — Operator/Controller Detail](#84-dfd--operatorcontroller-detail)
  - [8.5 DFD — ARM Template Generation & Deployment](#85-dfd--arm-template-generation--deployment)
- [9. Validation & Residual Risk ("Did we do a good enough job?")](#9-validation--residual-risk-did-we-do-a-good-enough-job)
- [10. PR‑ready integration (suggested placement)](#10-pr‑ready-integration-suggested-placement)
- [11. Additional References](#11-additional-references)

**Primary references**
- Microsoft Threat Modeling Tool (SDL): <https://learn.microsoft.com/azure/security/develop/threat-modeling-tool>
- OWASP Threat Modeling Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html>
- ARO service overview & security posture: <https://learn.microsoft.com/azure/openshift/intro-openshift>
- ARO‑RP repository & architecture map (Cosmos DB, frontend/backend, operators, CI): <https://github.com/Azure/ARO-RP>
- Azure ARM / RP contract & API guidance:
  - ARM overview: <https://learn.microsoft.com/azure/azure-resource-manager/management/overview>
  - Microsoft API Guidelines: <https://github.com/microsoft/api-guidelines>

---



## 1. System Overview & Scope
**ARO‑RP** is an Azure Resource Provider that provisions and manages **Azure Red Hat OpenShift (ARO)** clusters via the Azure Resource Manager [(ARM) control plane](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/control-plane-and-data-plane#control-plane).
The architecture consists of:

- **RP Frontend** (`pkg/frontend`): Go-based API server that handles ARM requests
- **RP Backend** (`pkg/backend`): Asynchronous workers that process cluster operations
- **Cosmos DB** (`pkg/database`): Persistent storage for cluster state and metadata
- **ARM Template Generation** (`pkg/deploy`): Generates infrastructure-as-code templates
- **Aro Operator** (`pkg/operator`): Kubernetes operator deployed inside ARO clusters to manage cluster invariants
- **CI/CD Pipeline** (`.pipelines/`): Azure Pipelines for build, test, and deployment

The **aro-operator** runs as a deployment inside each ARO cluster in the `openshift-azure-operator` namespace, with controllers for machine management, networking, monitoring, and other cluster operations.


**External environment** (from ARO docs): ARO is jointly engineered/run by Microsoft & Red Hat; integrates **Microsoft Entra ID**; control plane and nodes are patched & monitored on behalf of customers; clusters can be public or private with Azure networking.
Source: <https://learn.microsoft.com/azure/openshift/intro-openshift>

### 1.1 Trust Zones & Boundaries
- **Public/Internet** → Azure ARM → **ARO‑RP frontend**
- **CI zone** (GitHub → Azure Pipelines → ARM template generation)
- **Provider data plane** (ARO‑RP backend ↔ **Cosmos DB**; backend ↔ **Azure APIs**)
- **ARO cluster zone** (aro-operator deployed inside cluster ↔ OpenShift API)
- **ARM deployment zone** (ARM templates → Azure infrastructure provisioning)

### 1.2 Assets
- Azure credentials/secrets (MSI/SPN) & Cosmos DB keys.
- Cluster artifacts (kubeconfigs, operator credentials).
- Source code & build artifacts, pipeline tokens.
- RP API integrity/availability; customer metadata in Cosmos DB.

---

## 2. **Shared Responsibility Model**

> ARO is a **managed** OpenShift offering; responsibility splits across **Microsoft/Red Hat (service)** vs **customer (workloads & configuration)** vs **project maintainers (RP code, CI/CD)**.

- **Cloud platform (Azure)** — ensures underlying multi‑tenant fabric isolation, service continuity, and ARM surfaces. (ARM overview) <https://learn.microsoft.com/azure/azure-resource-manager/management/overview>
- **ARO service (Microsoft & Red Hat)** — patches/monitors control plane and nodes; delivers the managed SRE function and compliance of the platform.
  Source: ARO intro: *“No VMs to operate; control plane and nodes are patched/monitored on your behalf.”* <https://learn.microsoft.com/azure/openshift/intro-openshift>
- **Customer/Tenant** — defines network topology, RBAC, data residency, workload security, and app supply chain.
- **ARO‑RP project (this repo)** — secure SDLC, CI/CD, RP runtime integrity, Cosmos DB access, and alignment with ARM/RP contract & Microsoft API Guidelines.
  Sources: ARO‑RP repo; API guidelines. <https://github.com/Azure/ARO-RP> <https://github.com/microsoft/api-guidelines>

**Implications for threats:**
- Some risks (e.g., Azure regional outages, ARM auth) are **assumed controlled** by Azure but must be accounted for as dependencies.
- The RP code, CI, and operator logic remain **our direct responsibility**.

---

## 3. Managed Services & APIs (ARM RP Contract)
- ARO‑RP implements an **Azure Resource Provider** behind ARM, following the ARM/RP RPC and Microsoft API Guidelines (idempotency, long‑running operations, error shapes).
  Sources: ARO‑RP README outbound links; ARM/API docs.
  <https://github.com/Azure/ARO-RP> • <https://learn.microsoft.com/azure/azure-resource-manager/management/overview> • <https://github.com/microsoft/api-guidelines>
- **Cosmos DB** used for RP state with **optimistic concurrency** to avoid document corruption on concurrent writes.
  Source: ARO‑RP README describes heartbeat + optimistic concurrency. <https://github.com/Azure/ARO-RP>

**Threat considerations**
- **API tampering** (spec drift; non‑idempotent updates).
- **Authn/Authz** failures at ARM boundary; abuse of LRO status.
- **Data layer** misuse (Cosmos partition keys, key leakage, stale writes).

**Controls**
- Conformance tests to ARM guidelines; API schema & versioning gates.
- MSI/Key Vault, RBAC‑scoped data access; Cosmos private endpoints; rotate keys.
- Strong input validation, replay protection, and request signing at boundaries.

---

## 4. Multi‑tenant & Identity Federation
- **Multi‑tenant Azure control plane** exposes ARM → ARO‑RP; customer subscriptions isolate resources; **Entra ID** provides SSO & token issuance; clusters use Kubernetes RBAC integrated with enterprise IDPs.
  Source: ARO intro (Entra ID integration & RBAC). <https://learn.microsoft.com/azure/openshift/intro-openshift>

**Threat considerations**
- **Confused deputy** via cross‑subscription operations; over‑scoped service principals.
- **Tenant boundary** bypass through mis‑tagged resource operations or shared agent pools.
- **Federation misconfig** yielding token audience issues or stale refresh tokens.

**Controls**
- Strict scoping of RP identities to required subscriptions/RGs only; deny‑by‑default IAM.
- CI agent pool isolation **per project**; no cross‑tenant credentials on runners.
- Token validation (aud/iss/exp), short token lifetimes, and managed identity where possible.

---

## 5. Dynamic Infrastructure: IaC, Containers, Runners
- **IaC**: `deploy/` contains ARM templates for dev/prod; Swagger/Autorest artifacts exist in repo.
- **Containers**: numerous `Dockerfile.*` for CI tools/operators; OpenShift workloads are containerized by definition.
- **CI runners**: Azure Pipelines with ephemeral Microsoft‑hosted agents recommended; self‑hosted require isolation.
  Source: repo layout & Dockerfiles; Azure Pipelines security guidance.
  <https://github.com/Azure/ARO-RP> • <https://learn.microsoft.com/azure/devops/pipelines/security/overview>

**Threat considerations**
- **IaC drift** and misconfiguration; promotion of unreviewed templates.
- **Container supply chain** (base image tampering; unpinned digests).
- **Runner persistence** (secret residue; lateral movement between repos).

**Controls**
- IaC code‑owners + policy‑as‑code (lint + `what-if` gates); artifact promotion only from signed builds.
- Pin image digests; use private registries; enable image signing/verification.
- Microsoft‑hosted agents; if self‑hosted, run as low‑privileged local accounts with network isolation and frequent re‑imaging.
  Guidance: <https://learn.microsoft.com/azure/devops/pipelines/security/misc>

---

## 6. Threats (STRIDE) & Mitigations

> The following consolidates risks across CI/CD, RP runtime, data store, and cluster operators.

### S — Spoofing
- Forged identities in PRs or LLM/MCP tool descriptors; misuse of RP MSI.
**Mitigations:** Signed commits + branch protection; Entra‑based MSI, audience/issuer validation; default‑deny MCP tools.

### T — Tampering
- PR modifies pipeline to exfiltrate secrets (PPE class); dependency poisoning; API request manipulation; Cosmos write races.
**Mitigations:** Deny CI write on PR; pin third‑party tasks/actions by commit SHA; SCA/SAST; input validation; Cosmos ETags & optimistic concurrency.

### R — Repudiation
- Unattributed merges; missing audit trail for IaC promotions.
**Mitigations:** Require signed commits; enforce PR reviews; artifact provenance in release notes.

### I — Information Disclosure
- Secrets in logs; runner filesystem residue; cluster creds exposure.
**Mitigations:** Masking; ephemeral hosted runners; `persistCredentials: false`; Key Vault; rotate secrets; no secrets in AI/MCP contexts.

### D — Denial of Service
- PR storms triggering expensive builds; hot partitions in Cosmos; API flooding.
**Mitigations:** PR build rate limits; build approval for external forks; Cosmos RU monitoring & backoff; API throttling.

### E — Elevation of Privilege
- PR workflows get write tokens; over‑privileged RP identity; operator CRDs bypassing RBAC.
**Mitigations:** Azure Pipelines toggles (limit scope; protect repo access); least‑privilege IAM; admission controls + signed operator images.

**Key references**
- PPE & PR‑write classes (general CI risk pattern): OWASP CI/CD Top‑10 (CICD‑SEC‑4). <https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-04-Poisoned-Pipeline-Execution>
- Azure Pipelines hardening (job tokens, scope, repo protection): <https://learn.microsoft.com/azure/devops/pipelines/process/access-tokens> • <https://learn.microsoft.com/azure/devops/pipelines/security/secure-access-to-repos>

---

## 7. Prescriptive Security Controls (enforcement)

### 7.1 Branch & Commit Policy (GitHub)
- **Require signed commits** on `main` and release branches; **require PR reviews** (≥2); **required status checks** from PR validation pipeline; restrict rebase merges if signatures become problematic.
GitHub docs: <https://docs.github.com/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches>

### 7.2 CI/CD (Azure Pipelines) — deny write on PR
- Enable: **Limit job authorization scope to current project**, **Protect access to repositories in YAML pipelines**.
- PR validation runs with read‑only token; set `persistCredentials: false`; forbid `System.AccessToken` in PR jobs.
- Use two‑stage pattern: PR job (read‑only) → post‑validation job (base repo context) that only posts status.
Docs: <https://learn.microsoft.com/azure/devops/pipelines/security/overview> • <https://learn.microsoft.com/azure/devops/pipelines/security/secure-access-to-repos>

### 7.3 LLM / MCP Policy (contributor tooling)
- **Default‑deny** MCP servers/tools and third‑party LLMs; maintain allowlist; scan with **mcp‑scan**; pin tool versions; no secrets or filesystem access in agent contexts.
Background: Tool‑poisoning & shadowing discussions: <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks>

### 7.4 Crypto Baseline (transport & SSH)
- **TLS**: enforce **TLS 1.2+** (prefer 1.3) on edges (e.g., Azure App Gateway policies 20220101/20220101S/CustomV2).
  - Guidance & timelines: <https://learn.microsoft.com/lifecycle/announcements/tls-support-ending-10-31-2024> • <https://learn.microsoft.com/azure/application-gateway/application-gateway-ssl-policy-overview>
- **SSH**: prefer **ed25519** or RSA‑SHA2; disable `ssh-rsa` (SHA‑1). Validate your environment for current mitigations (e.g., Terrapin class).
  - Baseline suites: <https://learn.microsoft.com/power-platform/admin/server-cipher-tls-requirements>

### 7.5 Pre‑commit hooks (local + CI reuse)
Starting suggested configuration:
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v6.0.0
    hooks:
      - id: trailing-whitespace
      - id: end-of-file-fixer
      - id: check-yaml
      - id: check-added-large-files

  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.28.0
    hooks:
      - id: gitleaks
        args: ["git", "--redact"]

  - repo: https://github.com/golangci/golangci-lint
    rev: v2.5.0
    hooks:
      - id: golangci-lint
        args: ["-c", ".golangci.yml"]

  - repo: https://github.com/hadolint/hadolint
    rev: v2.14.0
    hooks:
      - id: hadolint
        stages: [pre-commit]

  - repo: local
    hooks:
      - id: gosec
        name: gosec
        entry: gosec ./...
        language: system
        files: \.go$

      - id: validate-imports
        name: validate-imports (Makefile)
        entry: make validate-imports
        language: system
        files: \.go$
        stages: [pre-commit]

      - id: validate-go
        name: validate-go (Makefile)
        entry: make validate-go
        language: system
        files: \.go$
        stages: [pre-push]  # heavy, run before push

      - id: megalinter-incremental
        name: Run MegaLinter
        entry: >
          npx -- mega-linter-runner@v7.7.0
          --container-name megalinter-incremental
          --remove-container
          --fix
          --env LOG_LEVEL=warning
          --filesonly
        language: system
        stages: [pre-push]
        require_serial: true
        description: >
          See https://megalinter.io/latest/mega-linter-runner/#usage and
          https://megalinter.io/latest/configuration/ if you wish to override the
          default arguments.

```

### 7.6 FLOSS / OpenSSF Best Practices (Passing)
- Ensure **LICENSE**, **SECURITY.md**, **CONTRIBUTING.md**, coherent roadmap/docs, HTTPS‑only project sites; then enroll the repo at **bestpractices.dev** (Passing).
Criteria: <https://www.bestpractices.dev/en/criteria>

---

## 8. Data Flow Diagrams (Mermaid)

> **Note:** Diagrams show trust boundaries and main flows; they are not exhaustive of every RPC or background task.

### 8.1 Main DFD — High Level
```mermaid
flowchart LR
  subgraph Internet
    Client[Azure Users / Tools]
  end
  subgraph Azure_ARM[Azure Resource Manager]
    ARM[ARM Control Plane]
  end
  subgraph RP[ARO-RP Service]
    FE[RP Frontend Go API]
    BE[RP Backend Workers]
    DB[(Cosmos DB)]
  end
  subgraph Azure[Azure Services]
    AZAPI[Azure APIs VNet, LB, VMs, etc.]
    ARO[ARO OpenShift Cluster]
    OP[aro-operator & controllers]
    OCP[OpenShift API]
  end

  Client --> ARM
  ARM --> FE
  FE <--> BE
  BE <--> DB
  BE <--> AZAPI
  BE -->|deploy| ARO
  ARO -->|contains| OP
  OP <--> OCP

  classDef boundary fill:#fff,stroke:#f66,stroke-width:2px;
  class ARM,FE,BE,DB,AZAPI,ARO,OP,OCP boundary;

```

### 8.2 DFD — CI/CD (GitHub → Azure Pipelines)
```mermaid
flowchart TB
  subgraph GitHub
    SRC[Source Code]
    PR["Pull Request (Fork/Internal)"]
  end
  subgraph CI[Azure Pipelines]
    PRJob["PR Validation <br>(read-only token)"]
    BuildJob["Build & Test"]
    DeployJob[Deploy RP Service]
    Artifacts[(Build Artifacts)]
    ARMGen[ARM Template Generation]
  end
  subgraph Azure[Azure Services]
    RPDeploy[RP Deployment]
    CosmosDB[(Cosmos DB)]
  end

  SRC --> PR
  PR --> PRJob
  PRJob --> BuildJob
  BuildJob --> ARMGen
  BuildJob --> Artifacts
  BuildJob --> DeployJob
  DeployJob --> RPDeploy
  RPDeploy --> CosmosDB
  DeployJob --> PR

  classDef boundary fill:#fff,stroke:#f66,stroke-width:2px;
  class PRJob,BuildJob,DeployJob,ARMGen,RPDeploy,CosmosDB boundary;
```

### 8.4 DFD — Operator/Controller Detail
```mermaid
flowchart TB
  subgraph ARO_Cluster[ARO OpenShift Cluster]
    OP[aro-operator]
    OCP[OpenShift API]
    Controllers[Controllers: machine, subnets, monitoring, etc.]
  end
  subgraph RP_Service[ARO-RP Service]
    BE[RP Backend]
  end

  BE -->|deploy & configure| OP
  OP -->|reconcile| OCP
  OP -->|manage| Controllers
  OCP -->|status/metrics| OP
  Controllers -->|status| OP
  OP -->|alerts/webhooks| BE

  classDef boundary fill:#fff,stroke:#f66,stroke-width:2px;
  class OP,OCP,Controllers,BE boundary;
```

### 8.5 DFD — ARM Template Generation & Deployment
```mermaid
flowchart TB
  subgraph RP_Code[ARO-RP Codebase]
    DeployPkg[pkg/deploy]
    ARMGen[ARM Template Generator]
    CmdAro[cmd/aro deploy]
  end
  subgraph Azure_ARM[Azure ARM]
    ARM[ARM Control Plane]
    Templates[ARM Templates]
  end
  subgraph Azure_Resources[Azure Resources]
    VMs[Virtual Machines]
    VNets[Virtual Networks]
    LBs[Load Balancers]
    Storage[Storage Accounts]
  end

  DeployPkg --> ARMGen
  ARMGen --> Templates
  CmdAro -->|deploy| ARM
  ARM -->|provision| VMs
  ARM -->|provision| VNets
  ARM -->|provision| LBs
  ARM -->|provision| Storage

  classDef boundary fill:#fff,stroke:#f66,stroke-width:2px;
  class ARMGen,Templates,ARM,VMs,VNets,LBs,Storage boundary;
```

---

## 9. Validation & Residual Risk (“Did we do a good enough job?”)
- **Design review** using SDL/OWASP checklists; track threats in issues with owners & due dates.
- **Tests:** CI gates for SAST/SCA, IaC lint & policy, API contract tests, operator E2E on ephemeral clusters.
- **Monitoring:** Cosmos RU/latency, RP API health, cluster operator alerts.
- **Residuals:** Platform‑level dependencies (ARM availability, Azure regional incidents), customer misconfiguration, and third‑party ecosystem risks (images, registries, MCP tools) are **accepted** with compensating controls as documented.

---

## 10. PR‑ready integration (suggested placement)
- Add this file at: `docs/threat-model/ARO-RP-threat-model.md`
- Update `SECURITY.md` with: signed commits, CI PR policy, crypto baseline.
- Add `docs/ai-policy.md` (default‑deny MCP/LLM).
- Wire a **PR Validation** pipeline file in `.pipelines/` following §7.2 and mark it as a **required status check**.

---

## 11. Additional References
- ARO‑RP repo map & docs: <https://github.com/Azure/ARO-RP>
- ARO documentation hub: <https://learn.microsoft.com/azure/openshift/>
- Azure Pipelines security (tokens, scopes, agents):
  <https://learn.microsoft.com/azure/devops/pipelines/process/access-tokens> • <https://learn.microsoft.com/azure/devops/pipelines/security/secure-access-to-repos> • <https://learn.microsoft.com/azure/devops/pipelines/security/misc>
- OpenSSF Best Practices (Passing): <https://www.bestpractices.dev/en/criteria>
