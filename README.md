# FreshTrust-MCP

### Secure, provenance-aware question answering and dependency analysis for GitHub repositories

FreshTrust-MCP is a Python-based application that connects to GitHub repositories through the **Model Context Protocol (MCP)** and helps users inspect repository content using retrieval-augmented generation (RAG). It is designed to support repository-level questions while incorporating access checks for private repositories, source-linked responses, freshness context, evaluation telemetry, and dependency vulnerability lookup.

<p align="center">
  <a href="https://freshtrust-mcp.onrender.com/"><strong>Live Application</strong></a>
  ·
  <a href="https://github.com/monishasrinivas-04/FreshTrust-MCP"><strong>Source Code</strong></a>
</p>

---

## Table of contents

- [Problem addressed](#problem-addressed)
- [Key capabilities](#key-capabilities)
- [System architecture](#system-architecture)
- [Repository question-answering workflow](#repository-question-answering-workflow)
- [Private repository access flow](#private-repository-access-flow)
- [Dependency vulnerability scanning](#dependency-vulnerability-scanning)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Running the application](#running-the-application)
- [Evaluation and telemetry](#evaluation-and-telemetry)
- [Security considerations](#security-considerations)
- [Limitations](#limitations)
- [Future enhancements](#future-enhancements)

## Problem addressed

Understanding an unfamiliar software repository often requires manually locating files, following dependencies between modules, checking implementation details, and verifying whether an answer is supported by the source code. Private repositories introduce an additional access-control requirement. Dependency manifests also need to be checked independently for known security advisories.

FreshTrust-MCP brings these activities into one interface: repository content can be retrieved through GitHub MCP, relevant context can be selected for an LLM-generated response, and supporting source information can be exposed to the user. A separate dependency-scanning workflow queries the OSV vulnerability database for supported package manifests.

## Key capabilities

- **MCP-based repository access:** Uses GitHub MCP tools as the repository interaction layer.
- **Repository question answering:** Uses a RAG workflow to retrieve relevant repository context before generating an answer.
- **Public and private repository workflows:** Supports repository analysis with an access path appropriate to the repository's visibility.
- **Private-repository consent:** Sends an owner/administrator approval request through Brevo before proceeding with the protected analysis workflow.
- **Source provenance:** Associates generated responses with retrieved repository sources and line information where available.
- **Freshness context:** Uses repository commit metadata as an input to source-freshness evaluation.
- **Evaluation telemetry:** Records execution information and retrieval/citation-related measurements without treating citation validity as proof of semantic correctness.
- **Dependency vulnerability lookup:** Checks supported dependency files against the OSV vulnerability service.

## System architecture


The diagram below represents the major logical components and their interactions. The dependency scanner is shown as a separate branch because it performs manifest-based vulnerability lookup rather than participating in every RAG question-answering request.

```mermaid
flowchart TD
    U[User] --> UI[Gradio User Interface]
    UI --> APP[Application Layer<br/>FastAPI routes and request handling]

    APP --> ACCESS{Repository visibility}
    ACCESS -->|Public| MCP[GitHub MCP Client]
    ACCESS -->|Private| AUTH[Private Access Validation]
    AUTH --> CONSENT[Owner / Administrator Consent]
    CONSENT -->|Approved| MCP
    CONSENT -->|Rejected / expired| DENY[Access Declined Response]
    DENY --> UI

    MCP --> GH[GitHub MCP Server and Repository Tools]
    GH --> FETCH[Repository Files and Commit Metadata]
    FETCH --> PRE[Content Processing and Chunking]
    PRE --> RET[RAG Retrieval and Ranking]
    RET --> CTX[Selected Evidence and Provenance]
    CTX --> LLM[LLM Answer Generation]
    LLM --> RESP[Answer with Source References]
    RESP --> UI

    RET -. retrieval measurements .-> EVAL[Evaluation and Telemetry]
    RESP -. execution outcome .-> EVAL
    FETCH -. commit information .-> FRESH[Freshness Assessment]
    FRESH -. freshness signals .-> RET

    APP --> SCAN[Dependency Scanner]
    SCAN --> MAN[Supported Dependency Manifests]
    MAN --> OSV[OSV Vulnerability Service]
    OSV --> VULN[Vulnerability Findings]
    VULN --> UI
```

### Architecture layers

| Layer | Responsibility |
|---|---|
| Presentation | Provides the Gradio interface for repository URLs, questions, credentials where required, and results. |
| Application/API | Handles incoming requests, coordinates workflows, and returns responses. |
| Access control | Applies the public/private repository access path and the private-repository approval process. |
| MCP integration | Communicates with GitHub through MCP tools to obtain repository information and content. |
| RAG pipeline | Processes repository content, retrieves relevant evidence, and prepares context for answer generation. |
| LLM layer | Generates a response from the retrieved context. |
| Provenance and freshness | Tracks source references and uses commit metadata to inform freshness assessment. |
| Evaluation | Aggregates retrieval, citation, freshness, reliability, and latency-related telemetry. |
| Dependency analysis | Parses supported dependency manifests and queries OSV for known vulnerabilities. |

## Repository question-answering workflow

1. The user supplies a GitHub repository URL and a question through the interface.
2. The application identifies the repository access path.
3. For a private repository, the protected workflow requires the repository owner or administrator to approve the request through the email approval mechanism.
4. After access is authorized, the GitHub MCP client invokes the relevant repository tools.
5. Retrieved repository content is prepared for retrieval, including the processing and chunking steps used by the RAG pipeline.
6. The retriever selects relevant evidence for the submitted question. Repository source information is retained for provenance.
7. The LLM receives the question and selected context and generates a response.
8. The application presents the response and available source references. Execution and evaluation information can be recorded for analysis.

## Private repository access flow

Private repository access is guarded by an explicit approval step. The user supplies the repository details and the credential required by the configured private-repository workflow. The application requests approval from the repository owner or administrator through Brevo email delivery.

- **Approved:** the request can proceed to repository retrieval and analysis.
- **Rejected:** the application displays an access-declined response; repository analysis and answer generation are not performed for that rejected request.
- **Expired or already-used link:** the application rejects the decision request rather than reusing it.

Do not place personal access tokens, email credentials, API keys, or other secrets in source control. Configure secrets through the deployment environment.

## Dependency vulnerability scanning

The dependency scanner is a distinct analysis path. It reads supported dependency manifest or lock files, extracts package/version information, and queries the **Open Source Vulnerabilities (OSV)** service to identify matching advisories.

The currently supported input formats are:

- `requirements.txt`
- `pyproject.toml`
- `Pipfile.lock`
- `poetry.lock`

The scanner reports findings returned by the vulnerability lookup service. Results depend on the package identifiers and versions that can be parsed from the supplied files and on the advisory data available from OSV.

## Technology stack

| Area | Technology |
|---|---|
| Language | Python |
| User interface | Gradio |
| API/application layer | FastAPI |
| Workflow orchestration | LangGraph |
| Repository integration | GitHub MCP |
| Retrieval approach | Retrieval-Augmented Generation (RAG) |
| LLM integration | Configured language-model provider |
| Private-access notification | Brevo |
| Dependency advisory source | OSV |
| Testing | pytest |
| Deployment | Docker and Render |

> Keep this table synchronized with the versions and providers configured in the current deployment. The README intentionally avoids pinning version numbers that may change.

## Project structure

The repository is organized by responsibility. The main folders include:

```text
FreshTrust-MCP/
├── agents/          # Workflow and orchestration components
├── config/          # Application configuration
├── docs/            # Project documentation
├── evaluation/      # Evaluation metrics and execution telemetry
├── llm/             # Language-model integration
├── mcp_layer/       # GitHub MCP integration and repository tools
├── rag/             # Retrieval and evidence preparation
├── rate_limiting/   # Rate-limit handling components
├── security/        # Access-control and security-related components
├── tests/           # Automated tests
├── app.py           # Application entry point and interface/API setup
├── requirements.txt # Python dependencies
├── Dockerfile       # Container build configuration
└── render.yaml      # Render deployment configuration
```

Some submodules and filenames may evolve as the implementation changes.

## Getting started

### Prerequisites

- Python version compatible with the repository's `.python-version` file.
- Git.
- Access to the required GitHub MCP endpoint.
- Credentials for the configured LLM provider.
- Brevo credentials for the private-repository approval email workflow.
- OSV access for dependency vulnerability lookups.

### Clone the repository

```bash
git clone https://github.com/monishasrinivas-04/FreshTrust-MCP.git
cd FreshTrust-MCP
```

### Create and activate a virtual environment

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Configuration

1. Create a local environment file from the example:

   **PowerShell**
   ```powershell
   Copy-Item .env.example .env
   ```

   **macOS / Linux**
   ```bash
   cp .env.example .env
   ```

2. Open `.env` and populate the variables required by the current `.env.example` and application configuration.
3. Add provider credentials and Brevo settings using the exact variable names expected by the project.
4. Never commit `.env` or real credentials. Keep `.env.example` limited to placeholder values.

The required environment-variable names can change with configuration updates. Treat `.env.example` and `config/` as the source of truth; do not copy secret values into this README.

## Running the application

From the repository root, with the virtual environment activated:

```bash
python app.py
```

Open the local URL printed by the application in the terminal.

## Evaluation and telemetry

The evaluation module includes measures for retrieval quality when labelled relevant source paths are supplied, source freshness, citation-to-retrieval provenance, and execution behavior.

Examples of tracked measures include:

- Precision@k, Recall@k, and Mean Reciprocal Rank (MRR) for labelled retrieval runs.
- Similarity and freshness aggregates supplied by the retrieval/freshness components.
- Citation provenance precision and retrieved-source citation coverage.
- Execution success/failure and latency summaries.
- Optional human review ratings and groundedness/completeness feedback.

**Interpretation note:** provenance validation checks whether cited source locations overlap retrieved source ranges. It does not independently prove that a generated statement is semantically correct. Retrieval metrics that require expected relevant paths are unavailable when no labels are supplied.

## Security considerations

- Keep credentials in environment variables or the approved secret-management mechanism.
- Do not commit `.env`, personal access tokens, Brevo API keys, or LLM provider keys.
- Use least-privilege repository permissions for credentials.
- Treat owner/administrator approval as an access-control gate, not as a substitute for GitHub authorization.
- Review deployment logs and error messages to ensure that credentials and private repository contents are not exposed.
- Use the private-repository workflow only with repositories for which you have authorization.

## Limitations

- Generated answers depend on the quality, completeness, and relevance of retrieved repository context.
- Source provenance helps users inspect supporting material but does not guarantee semantic correctness.
- Retrieval precision/recall/MRR require labelled expected source paths.
- Freshness measurements depend on the commit metadata and freshness values available to the application.
- OSV results are limited to supported manifest formats and advisories present in the OSV database.
- Public/private access behavior depends on the configured GitHub MCP endpoint and its authentication policy.

## Future enhancements

Potential extensions include broader manifest support, expanded automated evaluation datasets, more detailed retrieval benchmarking, richer security audit reporting, and additional repository-provider integrations.

---

## License

No license is specified here. Add a `LICENSE` file and update this section if you intend to distribute the project under a particular open-source license.

## Acknowledgements

- [Model Context Protocol](https://modelcontextprotocol.io/)
- [GitHub MCP Server](https://github.com/github/github-mcp-server)
- [Open Source Vulnerabilities (OSV)](https://osv.dev/)
- [LangGraph](https://www.langchain.com/langgraph)
- [Gradio](https://www.gradio.app/)
- [FastAPI](https://fastapi.tiangolo.com/)
