# TrustVault — Secure Document Management System

**Private storage. Controlled sharing. Verifiable activity.**

TrustVault is a security-focused web application designed to help organizations store, manage, and share confidential documents while maintaining explicit access control and accountability.

The application combines role-based access control (RBAC), document-level permissions, server-side authentication, persistent PostgreSQL storage, and a tamper-evident audit trail.

Every protected document operation is authorized by the backend. Hiding an action in the user interface is not treated as a security control.

Document Owners retain control over their documents, while administrators manage accounts, review role-upgrade requests, and verify audit integrity without automatically receiving access to confidential document contents.

---

## Live Application

| Resource | Details |
|---|---|
| Live Demo | [Launch TrustVault](https://trustvault-mkco.onrender.com/) |
| Application Hosting | Render |
| Hosted Database | Neon PostgreSQL |
| Architecture | Full-stack, same-origin web application |
| Backend | Node.js and Express.js |
| Frontend | HTML, CSS and Vanilla JavaScript |

The hosted application may experience a short initial loading delay depending on hosting and database availability.

This README describes the current source-code implementation. The hosted application reflects its deployed revision and may differ from the local development version.

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Key Features](#key-features)
- [Live Demo Accounts](#live-demo-accounts)
- [Demo Walkthrough](#demo-walkthrough)
- [User Roles and Permissions](#user-roles-and-permissions)
- [How TrustVault Works](#how-trustvault-works)
- [Technology Stack](#technology-stack)
- [System Architecture](#system-architecture)
- [Database Design](#database-design)
- [Security Design](#security-design)
- [Audit Logging and Integrity](#audit-logging-and-integrity)
- [Local Development Setup](#local-development-setup)
- [API Documentation](#api-documentation)
- [Testing and Verification](#testing-and-verification)
- [Project Structure](#project-structure)
- [Deployment](#deployment)
- [Limitations](#limitations)
- [Future Improvements](#future-improvements)
- [Troubleshooting](#troubleshooting)
- [Documentation Index](#documentation-index)
- [Responsible Usage](#responsible-usage)
- [License](#license)

---

## Problem Statement

Organizations regularly handle sensitive documents such as financial records, internal reports, project documents, and confidential business information.

Traditional document-sharing methods can introduce several security and operational challenges:

- Documents may be shared with unauthorized individuals.
- Public download links may remain accessible after access should have been revoked.
- Users may receive more permissions than necessary.
- Administrators may receive unnecessary access to confidential information.
- Organizations may lack reliable records of document-related activities.
- Unauthorized operations may go unnoticed.

TrustVault addresses these challenges by enforcing document ownership, explicit user-specific permissions, server-side authorization, permission revocation on subsequent requests, and tamper-evident audit logging.

The primary objective is to ensure that users access only the documents they are authorized to access while preserving accountability for security-relevant actions.

---

## Key Features

| Feature | Description |
|---|---|
| Secure Authentication | bcrypt password hashing and PostgreSQL-backed server-side sessions. |
| Role-Based Access Control | Three distinct roles: Admin, Document Owner, and Viewer. |
| Private Document Storage | Document binaries stored persistently in PostgreSQL. |
| Document Management | Upload, organize, search, view, and manage documents. |
| Granular Sharing | Explicit Read and Edit permissions for individual accounts. |
| Permission Revocation | Access is evaluated against the current permission state on subsequent requests. |
| Secure File Validation | Server-side content validation for PDF, JPEG, and PNG files. |
| Advanced Search | Search by document name, description, owner, category, and creation date. |
| Role-Upgrade Requests | Viewers can request Document Owner access for administrator approval. |
| Administrative Controls | User management, account disabling, role promotions, and request review. |
| Audit Trail | SHA-256 hash-chained records of security-relevant activities. |
| Audit Integrity Verification | Detect inconsistencies in recorded audit history. |
| Profile Management | Account information, profile updates, and password changes. |
| Responsive Interface | Role-aware navigation and responsive application layouts. |
| Automated Testing | Regression tests for application functionality and security boundaries. |

---

## Live Demo Accounts

Use the following designated demo accounts to explore TrustVault.

| Role | Email | Password |
|---|---|---|
| Admin | `admin@trustvault.local` | `Admin#2026Demo` |
| Document Owner | `owner1@trustvault.local` | `Owner1#2026Demo` |
| Viewer | `viewer1@trustvault.local` | `Viewer1#2026Demo` |

**Demo application:** [https://trustvault-mkco.onrender.com/](https://trustvault-mkco.onrender.com/)

These accounts are intended exclusively for demonstration and evaluation of an isolated environment containing synthetic data.

Never reuse these passwords for real accounts or production environments. Do not upload personal, confidential, or business-sensitive information to the public demo.

Additional demo accounts may be available for testing multi-user document-sharing workflows.

---

## Demo Walkthrough

The following walkthrough demonstrates the primary functionality of TrustVault.

### Admin

1. Sign in using the Admin demo account.
2. Explore the administrative dashboard.
3. Open the Users page and inspect registered accounts.
4. Open the Requests page.
5. Review pending Document Owner upgrade requests.
6. Approve or reject an eligible request using the required decision information.
7. Open the Audit log.
8. Inspect recorded activities and run audit-chain integrity verification.

Administrators manage the platform but do not receive automatic access to private document contents.

### Document Owner

1. Sign in using the Document Owner demo account.
2. Upload a supported PDF, JPEG, or PNG document.
3. Open the My documents page.
4. Search or filter the uploaded document.
5. Share the document with a registered Viewer.
6. Grant Read or Edit permission.
7. Revoke the permission when required.
8. Delete an owned synthetic test document if necessary.

### Viewer

1. Sign in using the Viewer demo account.
2. Open Shared with me.
3. Access a document explicitly shared by a Document Owner.
4. Verify that available actions depend on the granted permission.
5. Confirm that document upload and ownership-management features are unavailable.
6. Explore the Request Document Owner Access page.
7. Submit an upgrade request when appropriate.
8. Review the request status.

Avoid changing the role of a primary shared demo account during routine evaluation. Use a separate test account when demonstrating role promotion.

### End-to-End Permission Revocation

```text
Document Owner uploads a document
                 |
                 v
Owner grants Read access to a Viewer
                 |
                 v
Viewer successfully accesses the document
                 |
                 v
Owner revokes the permission
                 |
                 v
Viewer attempts to access the document again
                 |
                 v
Backend denies the unauthorized request
```

Revocation is enforced by the server and does not depend on whether the browser still displays an existing button or document reference.

---

## User Roles and Permissions

TrustVault separates platform-level roles from individual document permissions.

### Platform Roles

| Capability | Admin | Document Owner | Viewer |
|---|---|---|---|
| Sign in and manage profile | Yes | Yes | Yes |
| Access explicitly shared documents | With grant | With grant | With grant |
| Upload documents | No | Yes | No |
| Manage owned documents | No | Yes | No |
| Grant or revoke permissions | No | Own documents only | No |
| Delete owned documents | No | Yes | No |
| Edit shared documents | With Edit grant | With Edit grant | With Edit grant |
| Request Document Owner access | No | No | Yes |
| Review role-upgrade requests | Yes | No | No |
| Manage user accounts | Yes | No | No |
| Review administrative audit logs | Yes | No | No |
| Verify audit-chain integrity | Yes | No | No |
| Automatically access confidential documents | No | No | No |

All document operations remain subject to the application's backend authorization rules.

### Document-Level Permissions

| Permission | Description |
|---|---|
| Owner | Full authorized management of the owned document, including sharing, revocation, and deletion. |
| Read | View and access the document through supported operations. |
| Edit | Read access plus permitted editing operations. |
| No permission | Access is denied unless another valid authorization rule applies. |

An Edit grant does not transfer document ownership or automatically permit sharing, permission management, or deletion.

### Role Transition Policy

- New self-registered accounts receive the Viewer role.
- Viewers may request promotion to Document Owner.
- Administrators review and approve or reject eligible requests.
- Users cannot elevate their own roles.
- Direct authorized promotions resolve pending upgrade requests transactionally.
- Document Owner-to-Viewer transitions are intentionally unsupported.
- Unsupported Owner-to-Viewer transitions are rejected by the backend with HTTP 409 Conflict.
- Admin accounts are protected against role and status changes through the administration interface.
- Administrators cannot change their own role or account status.
- Administrative role and status changes require a reason of 10–500 characters and are audited.

```text
Viewer
   |
   | Requests Document Owner access
   v
Administrator review
   |
   +---- Rejected ----> Remains Viewer
   |
   +---- Approved ----> Document Owner
```

TrustVault intentionally supports a promotion-only role transition policy to avoid document ownership conflicts, unintended permission revocation, and automatic exposure of confidential documents.

Role administration does not automatically transfer document ownership, delete documents, or grant administrators access to private document contents.

For detailed authorization rules, refer to [docs/PERMISSIONS.md](docs/PERMISSIONS.md).

---

## How TrustVault Works

### 1. Registration and Authentication

A new user registers as a Viewer.

Passwords are hashed using bcrypt with 12 rounds. Successful authentication establishes a server-side session backed by PostgreSQL.

Protected operations are evaluated by the backend using the authenticated account and current authorization state.

The browser does not determine the user's authorization by itself.

### 2. Document Upload

Only authorized Document Owners can upload documents.

The backend validates file contents using binary signatures rather than trusting the filename or client-provided MIME type.

Supported formats:

- PDF
- JPEG
- PNG

Maximum file size: **5 MiB (5,242,880 bytes)**.

Files exceeding the limit are rejected with HTTP 413.

Validated document binaries are stored in PostgreSQL, with a local write-through filesystem cache.

### 3. Document Search



Users can search accessible documents using:

- Document name.
- Description.
- Category.
- Owner name or email.
- Creation-date range.

The text search matches document names and descriptions. Category, owner, and creation-date filters can be used independently or together without requiring a text query.

Category matching is case-insensitive and exact. Date-only end filters include the corresponding UTC day.

Search results are restricted to documents the authenticated user owns or has permission to access.

Pagination applies to the authorized, filtered results.

### 4. Document Sharing

A Document Owner selects a registered user and grants Read or Edit permission for a specific document.

Permissions are scoped to the selected account and document.

Sharing a document does not change the recipient's platform role or transfer ownership.

### 5. Permission Revocation

Owners can revoke previously granted permissions.

The next protected request is evaluated against the current database state. A user whose access has been revoked cannot continue accessing the document through the application unless another valid authorization applies.

Revocation cannot remove copies that a recipient previously downloaded or otherwise retained outside the application.

### 6. Document Deletion

Only an authorized owner can delete an owned document.

The database transaction removes:

- Document metadata.
- Associated document permissions.
- The stored document blob.

The deletion event is recorded in the audit trail. Historical audit entries remain unchanged.

The local cached file is removed after the database transaction commits.

If filesystem cleanup fails, the API reports `storageCleanup: "pending"` so the remaining file can be handled by an operator.

There is no user-facing document restore workflow.

### 7. Role-Upgrade Requests

A Viewer who requires upload and ownership-management capabilities can request Document Owner access through the dedicated request interface.

The user can review their request history and supported request statuses.

Administrators review requests and approve or reject eligible submissions.

Approval requires a valid administrator decision reason and uses the centralized account-management service.

Upon approval, the user's role is updated according to the application's authorization and transaction rules.

A pending request does not grant elevated privileges.

### 8. Administrative Monitoring

Administrators can:

- Manage eligible user accounts.
- Disable and re-enable eligible accounts.
- Review role-upgrade requests.
- Inspect security-relevant audit events.
- Verify audit-chain integrity.

Disabling an account invalidates its existing sessions. Re-enabling the account does not restore previous sessions; the user must sign in again.

Administrative privileges do not automatically authorize access to another user's private documents.

---

## Technology Stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Runtime | Node.js 20+ |
| Backend Framework | Express.js 5.x |
| API Architecture | REST APIs |
| Database | PostgreSQL |
| Database Client | node-postgres (`pg`) |
| Password Hashing | bcrypt |
| Session Management | Express sessions |
| Session Persistence | connect-pg-simple |
| CSRF Protection | csrf-csrf |
| File Validation | file-type |
| HTTP Security | Helmet and Content Security Policy |
| Request Protection | Rate limiting and input validation |
| Audit Integrity | SHA-256 hash chaining |
| Testing | Jest and Supertest |
| Application Hosting | Render |
| Hosted Database | Neon PostgreSQL |
| Version Control | Git and GitHub |

The frontend and backend are served through the same Express application. A separate frontend framework or frontend development server is not required.

---

## System Architecture

TrustVault follows a layered application architecture that separates presentation, business logic, authorization, persistence, and auditing.

```text
+------------------------------------------+
|              Browser Client              |
|       HTML / CSS / Vanilla JavaScript    |
|          Role-aware user interface       |
+--------------------+---------------------+
                     |
                HTTP / HTTPS
                     |
+--------------------v---------------------+
|        Node.js / Express REST API        |
|                                          |
|  Authentication and session management   |
|  CSRF protection and input validation    |
|  Role and document authorization         |
|  Document and permission services        |
+--------------------+---------------------+
                     |
               PostgreSQL Client
                     |
+--------------------v---------------------+
|                 PostgreSQL               |
|                                          |
|  Users and sessions                      |
|  Documents and binary blobs              |
|  Permissions and role requests           |
|  Audit logs and chain state              |
+------------------------------------------+
```

Additional application components:

- Local write-through file cache.
- SHA-256 audit-chain generation and verification.
- Database-level audit immutability triggers.
- Centralized account and authorization services.

### Request Lifecycle

When a user attempts to open a document:

1. The browser sends a request to the Express API.
2. The backend validates the authenticated session.
3. The application identifies the current user, account status, and role.
4. Document ownership and permission rules are evaluated.
5. The requested operation is allowed or denied.
6. The backend retrieves authorized data from PostgreSQL when permitted.
7. The relevant audit event is recorded according to the application's audit policy.
8. The response is returned to the browser.

The browser provides the interface. The backend remains the authority for security-sensitive decisions.

---

## Database Design

TrustVault uses PostgreSQL to maintain relational data, persistent document binaries, authorization information, sessions, and audit records.

### Core Database Tables

| Table | Purpose |
|---|---|
| `users` | User accounts, password hashes, platform roles, account status, and profile information. |
| `documents` | Document metadata, ownership, categories, and file-related information. |
| `document_blobs` | Persistent binary contents of uploaded documents. |
| `document_permissions` | Individual document-level Read and Edit grants. |
| `requests` | Role-upgrade and supported request records. |
| `audit_logs` | Security-relevant events and cryptographic audit hashes. |
| `audit_chain_state` | Maintains the audit-chain state used during event generation. |
| `audit_incident_annotations` | Documents identified historical audit-chain incidents. |
| `user_sessions` | Persistent server-side authentication sessions. |

### Database Relationships

```text
users
  |
  +---- owns ------------> documents
  |                            |
  |                            +---- document_blobs
  |                            |
  |                            +---- document_permissions
  |
  +---- submits ---------> requests
  |
  +---- authenticates ---> user_sessions

audit_logs
  |
  +---- audit_chain_state
  |
  +---- audit_incident_annotations
```

The diagram represents conceptual application relationships rather than a complete foreign-key schema.

Database transactions are used for operations that require coordinated changes, including document deletion, account-status changes, and supported role-management workflows.

### Document Storage Strategy

Document binaries are stored directly in PostgreSQL's `document_blobs` table.

The application also maintains a local write-through file cache.

This design avoids relying solely on Render's ephemeral local filesystem. If local cache files are lost, database-backed document contents remain available.

For larger production workloads, dedicated private object storage could be evaluated as a future architectural improvement.

---

## Security Design

Security is enforced across the application, API, and database layers.

### Authentication

- Passwords are hashed using bcrypt.
- Password hashes are not exposed through normal user-facing responses.
- Server-side sessions identify authenticated accounts.
- Current account state is checked for protected operations.
- Disabled accounts cannot continue authorized use.
- Existing sessions are invalidated when accounts are disabled.

### Authorization

- Platform roles determine which categories of operations a user may perform.
- Document ownership and explicit permission grants determine document-specific access.
- Protected requests are validated by the backend.
- Client-supplied role information is not trusted.
- Administrators do not automatically bypass confidential document-access restrictions.
- Unsupported role transitions are rejected before account or document data is changed.

### Web Application Security

| Security Control | Purpose |
|---|---|
| CSRF Protection | Protects applicable state-changing requests against cross-site request forgery. |
| Helmet | Configures HTTP security headers. |
| Content Security Policy | Restricts permitted browser content and script sources. |
| Rate Limiting | Reduces abusive and excessive request activity. |
| bcrypt | Protects stored passwords through adaptive hashing. |
| Session Cookies | Supports authenticated server-side sessions. |
| Input Validation | Rejects invalid or unexpected input. |
| Parameterized Queries | Helps prevent SQL injection in database operations. |
| File Content Validation | Rejects unsupported file contents. |
| Fail-Closed Authorization | Prevents protected operations when authorization requirements are not satisfied. |
| Transactional Revalidation | Rechecks authorization within supported security-sensitive write operations. |

### Confidentiality Principles

TrustVault follows the principle of least privilege.

A platform role is not sufficient evidence of document access. A user must also satisfy the applicable ownership or permission rules.

Document permissions are not treated as permanent cached authorization decisions.

Application-level access control does not constitute end-to-end encryption or protection against every privileged infrastructure operator.

See [THREATS.md](THREATS.md) for the documented threat model and residual risks.

---

## Audit Logging and Integrity

TrustVault maintains a tamper-evident audit trail for security-relevant application activities.

Recorded activities include supported authentication events, document operations, permission grants and revocations, denied operations, and administrative account changes.

### SHA-256 Hash Chain

Each audit entry incorporates a cryptographic hash derived from the previous entry and relevant event data.

```text
Audit Entry 1
      |
      | Previous entry hash
      v
Audit Entry 2
      |
      | Previous entry hash
      v
Audit Entry 3
      |
      v
Audit Integrity Verification
```

Changing historical event data can cause a hash mismatch and break chain consistency.

Canonical JSON serialization supports consistent hashing of event details.

Database triggers reject ordinary attempts to update or delete audit records.

Transactional audit writes and concurrency controls help preserve consistency during supported security-sensitive operations.

### Historical Incident Handling

A historical audit-chain inconsistency is documented under incident identifier `INC-2026-438`.

The application preserves this historical evidence and reports the documented incident transparently during verification.

Historical audit records are not silently deleted, rewritten, or rehashed to conceal the inconsistency.

Refer to [docs/AUDIT.md](docs/AUDIT.md) for detailed incident handling and verification behavior.

### Security Guarantee


TrustVault provides tamper-evident auditing, not an absolute tamper-proof guarantee.


A sufficiently privileged database administrator may be capable of rewriting records and recomputing hashes.

External anchoring or independent immutable storage could provide stronger protection against this threat.

---

## Local Development Setup

### Prerequisites

Install the following:

- Node.js 20 or newer.
- npm.
- PostgreSQL.
- Git.

A separate local test database is required for running the automated regression suite.

### Step 1 — Clone the Repository

```bash
git clone https://github.com/PavanKumar1131/trustvault.git
cd trustvault
npm install
```

The repository URL above is the configured GitHub remote.

### Step 2 — Create Local Databases

For a fresh local installation, connect to PostgreSQL using pgAdmin Query Tool or psql and create two databases if they do not already exist:

```sql
CREATE DATABASE trustvault_dev;
CREATE DATABASE trustvault_test;
```

| Database | Purpose |
|---|---|
| `trustvault_dev` | Local application development and manual testing. |
| `trustvault_test` | Isolated automated regression testing. |

Do not recreate or reset existing databases containing application data.

### Step 3 — Configure Environment Variables

Copy `.env.example` to `.env` if a local environment file does not already exist.

Windows CMD:

```cmd
copy .env.example .env
```

macOS/Linux:

```bash
cp .env.example .env
```

Generate a secure session secret:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Configure the local environment:

```env
PORT=3000
NODE_ENV=development

DATABASE_URL="postgresql://postgres:<password>@127.0.0.1:5433/trustvault_dev?sslmode=disable"

TEST_DATABASE_URL="postgresql://postgres:<password>@127.0.0.1:5433/trustvault_test?sslmode=disable"

SESSION_SECRET="<generated-session-secret>"
RATE_LIMIT_API=1000
RATE_LIMIT_AUTH=30
```

Replace the placeholders with your own local configuration. URL-encode database passwords when necessary.

If PostgreSQL is running on a different port, such as 5433, update the port in both database URLs accordingly.

### Environment Variable Reference

| Variable | Purpose |
|---|---|
| `PORT` | Application HTTP port. |
| `NODE_ENV` | Runtime environment. |
| `DATABASE_URL` | Application database connection string. |
| `TEST_DATABASE_URL` | Dedicated automated test database connection string. |
| `SESSION_SECRET` | Secret used for session security. |
| `RATE_LIMIT_API` | General API rate-limit configuration. |
| `RATE_LIMIT_AUTH` | Authentication rate-limit configuration. |
| `TRUST_PROXY` | Reverse-proxy configuration for applicable hosted environments. |

Never commit real environment files, database credentials, or session secrets.

### Step 4 — Initialize the Database

After confirming that `DATABASE_URL` points to the intended local database, apply the schema:

```bash
npm run migrate
```

Check or synchronize schema definitions using the project's existing script:

```bash
npm run schema:sync
```

The migration system is designed to preserve historical audit records and support existing schema upgrades. Back up existing databases and review migration behavior before applying changes to valuable data.

### Step 5 — Seed Local Demo Accounts (Optional)

For a fresh, disposable development database, the existing seed script can initialize demo data:

```bash
npm run seed
```

**Warning:** The seed script can overwrite matching demo-account credentials and roles and may invoke audit-chain re-anchoring logic.

Inspect the seed configuration before running it.

Do not run the seed script against an existing valuable database, hosted demo database, or production database.

Local seeded credentials may differ from the hosted demo credentials.

### Step 6 — Start the Application

Development mode:

```bash
npm run dev
```

Standard application startup:

```bash
npm start
```

Open [http://localhost:3000](http://localhost:3000).

A separate frontend development server is not required.

### Step 7 — Verify Application Health

| Endpoint | Purpose |
|---|---|
| `/api/health` | Application health check. |
| `/api/health/db` | Database connectivity check. |

A successful database health check returns a response containing:

```json
{
  "status": "ok",
  "database": "connected"
}
```

If the database is unavailable, verify that PostgreSQL is running and that the configured host, port, database name, and authentication settings are correct.

---

## API Documentation

TrustVault exposes REST APIs for application functionality.

| API Area | Responsibilities |
|---|---|
| Authentication | Registration, login, logout, and session validation. |
| Profile | Account information, profile updates, and password changes. |
| Documents | Upload, retrieval, search, supported editing, and deletion. |
| Permissions | Document sharing and permission revocation. |
| Requests | Viewer-to-Document Owner upgrade workflow. |
| Administration | User management, request review, and supported role changes. |
| Audit | Audit-event retrieval and integrity verification. |
| Health | Application and database connectivity checks. |

All protected APIs enforce applicable authentication and authorization rules.

### Selected API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Application health. |
| GET | `/api/health/db` | Database connectivity. |
| GET | `/api/documents/summary` | Document Owner dashboard summary. |
| GET | `/api/admin/users` | Administrative user listing. |
| POST | `/api/admin/users` | Create an eligible user account. |
| PATCH | `/api/admin/users/:id/role` | Authorized Viewer-to-Document Owner promotion. |

Before publishing this table, verify all methods, endpoint paths, authorization requirements, and descriptions against the current Express route definitions.

For the complete endpoint reference, request parameters, response formats, and status codes, refer to [docs/API.md](docs/API.md).

---

## Testing and Verification

TrustVault uses Jest and Supertest to validate application functionality, authorization boundaries, security controls, and database behavior.

### Latest Local Regression Test Results

| Metric | Result |
|---|---:|
| Test Suites Passed | 19/19 |
| Automated Tests Passed | 485/485 |
| Failed Tests | 0 |
| Snapshots | 0 |
| Test Pass Rate | 100% |
| Execution Time | 126.365 seconds |
| Verification Date | December 1, 2026 |
| Environment | Local development and isolated test database |

The complete regression suite passed with zero reported test failures.

These results represent the recorded local verification of the current implementation. Automated test results do not constitute independent security certification or hosted application verification.

### Run the Regression Suite

```bash
npm test
```

Run tests in watch mode:

```bash
npm run test:watch
```

Generate coverage:

```bash
npm run test:coverage
```

### Database Isolation

The automated test suite requires a database named exactly `trustvault_test` on a loopback host.

Supported loopback hosts include:

- `127.0.0.1`
- `localhost`
- `::1`

The test configuration uses fail-closed isolation safeguards to prevent accidental migration or truncation of development, demo, or production databases.

The test suite performs destructive setup operations against its dedicated test database. Never store valuable application data in `trustvault_test`.

### Test Coverage Areas

- Authentication and session lifecycle.
- Role-based access control.
- Administrator authorization boundaries.
- Viewer-to-Document Owner promotions.
- Rejection of unsupported Owner-to-Viewer transitions.
- Guarded role and account-status transitions.
- Document upload and file validation.
- Upload-size boundary conditions.
- Search and filtering.
- Document sharing and revocation.
- Unauthorized access attempts.
- Document deletion and audit retention.
- CSRF protection and security headers.
- Concurrent security-sensitive operations.
- Database migrations and schema synchronization.
- Audit-chain verification.
- Historical incident preservation.
- Backup and recovery safeguards.
- Frontend behavior and role-specific navigation.

Git whitespace validation was also completed successfully using:

```bash
git diff --check
```

For additional testing instructions, refer to [docs/TESTING.md](docs/TESTING.md).

---

## Project Structure

```text
trustvault/
|
|-- public/
|   |-- landing.html
|   |-- index.html
|   |-- css/
|   |-- js/
|
|-- src/
|   |-- server.js
|   |-- config.js
|   |-- db.js
|   |-- init-db.js
|   |-- schema.sql
|   |-- routes/
|   |-- services/
|   |   |-- accessService.js
|   |   |-- documentService.js
|   |   |-- requestService.js
|   |   |-- userManagementService.js
|   |   |-- auditService.js
|   |   |-- storage.js
|   |
|   |-- scripts/

|       |-- migrate.js
|       |-- seed.js

|       |-- sync-schema.js
|       |-- schema.sql
|
|-- tests/
|   |-- authorization.test.js
|   |-- security.test.js
|   |-- documents.test.js
|   |-- role-upgrade.test.js
|   |-- concurrency.test.js
|   |-- search.test.js
|   |-- deletion-retention.test.js
|   |-- hardening-regressions.test.js
|   |-- frontend.test.js
|   |-- frontend.dom.test.js
|   |-- testDatabaseGuard.js
|
|-- tools/
|   |-- backup-database.js
|   |-- verify-backup-restore.js
|   |-- inspect-audit-chain.js
|
|-- docs/
|   |-- API.md
|   |-- PERMISSIONS.md
|   |-- AUDIT.md
|   |-- TESTING.md
|
|-- .env.example
|-- package.json
|-- README.md
|-- THREATS.md
|-- PROMPTS.md
```

This is a simplified overview of the principal application components. Verify all listed file paths against the actual repository.

---

## Deployment

TrustVault is deployed using Render and Neon PostgreSQL.

### Deployment Architecture

```text
User Browser
     |
     | HTTPS
     v
Render Web Service
     |
     | PostgreSQL connection
     v
Neon PostgreSQL
```

The Express application serves both the public landing page and the authenticated application interface.

### Production Configuration

Configure the following settings through the hosting provider:

- `NODE_ENV=production`
- Valid hosted `DATABASE_URL`
- Strong and unique `SESSION_SECRET`
- Appropriate `TRUST_PROXY` configuration

Production credentials must remain in the hosting provider's secret or environment configuration.

The automated test suite must never target the hosted application database.

### Storage Persistence

Render's filesystem may be ephemeral.

TrustVault addresses this by storing document binaries in PostgreSQL rather than treating local filesystem storage as the sole persistent copy.

### Deployment Verification

After an authorized deployment, verify:

- Application and database health.
- Admin, Document Owner, and Viewer login.
- Document upload and retrieval.
- Sharing and permission revocation.
- Role-upgrade request processing.
- Audit-event recording and integrity verification.

---

## Limitations

TrustVault intentionally documents its current limitations instead of claiming unsupported capabilities.

### Audit Integrity

The audit chain provides tamper evidence but is not externally anchored.

A sufficiently privileged database administrator may be able to rewrite records and recompute the chain.

### Supported File Formats

Only PDF, JPEG, and PNG files are supported.

Uploads are limited to 5 MiB per file.

File content is treated as authoritative. Server-side validation does not require the filename extension to match the detected supported content type.

### Document Deletion

Document deletion is permanent at the application level.

There is no user-facing document restoration feature.

Post-commit filesystem cleanup may fail, requiring operator intervention. Backup retention is separate from application-level deletion.

### Role Transitions

Viewer-to-Document Owner promotion is supported.

Document Owner-to-Viewer transitions are intentionally unsupported to avoid ownership conflicts and unintended effects on existing document permissions.

### External Copies

Permission revocation prevents subsequent unauthorized requests through TrustVault but cannot recall files previously downloaded outside the application.

### Scalability

Document binaries are stored in PostgreSQL, which may require architectural changes for very large document collections.

Search uses SQL LIKE predicates rather than a dedicated full-text search service.

Account lockout counters are maintained in process memory and would require a shared store for consistent multi-instance operation.

### Hosting

Hosted application and database cold starts may affect initial response times.

### Residual Security Risks

Refer to [THREATS.md](THREATS.md) for additional documented security limitations, threat scenarios, mitigations, and operational responsibilities.

---

## Future Improvements

Potential future enhancements include:

- Private object storage for larger document collections.
- PostgreSQL full-text search and optimized search indexes.
- Multi-factor authentication.
- Automated orphaned-file cleanup.
- Shared rate-limiting and account-lockout infrastructure.
- External audit-chain anchoring.
- Enhanced operational monitoring and alerting.
- Configurable document retention policies.
- Additional file formats with appropriate security validation.
- Stronger filename extension and content-type consistency validation.

These are proposed enhancements and are not presented as currently implemented features.

---

## Troubleshooting

| Issue | Possible Cause | Resolution |
|---|---|---|
| Database unavailable | PostgreSQL is stopped or the connection configuration is incorrect. | Start the intended PostgreSQL instance and verify the connection settings. |
| Database does not exist | Incorrect database name or PostgreSQL cluster. | Confirm the active cluster and database name before creating anything. |
| Login fails | Incorrect credentials, unavailable database, disabled account, or rate limiting. | Check database health and server logs before resetting credentials. |
| Local connection fails after restart | A manually started PostgreSQL instance has stopped. | Restart the intended database instance and confirm its configured port. |
| PostgreSQL authentication fails | Incorrect database password or connection configuration. | Verify credentials and the active PostgreSQL instance. |
| Upload rejected | Unsupported file content or file exceeds 5 MiB. | Upload a valid supported file within the size limit. |
| Viewer cannot access document | Missing or revoked permission. | Verify the current document grant. |
| Role change returns 409 | Unsupported transition or conflicting account state. | Verify the current role and supported promotion policy. |
| CSRF error | Missing or invalid CSRF token. | Use the application's configured token flow. |
| Test isolation failure | Incorrect test database host or name. | Use a loopback-hosted database named exactly `trustvault_test`. |
| Audit integrity warning | Documented historical incident or chain inconsistency. | Consult the audit documentation; do not rewrite historical records. |
| Storage cleanup pending | Database deletion completed, but local file cleanup failed. | Inspect and safely remove the identified orphaned file. |

---

## Documentation Index

| Document | Description |
|---|---|
| [API Documentation](docs/API.md) | Endpoint reference, validation rules, and response formats. |
| [Permissions](docs/PERMISSIONS.md) | Role definitions and document-level authorization. |
| [Audit Documentation](docs/AUDIT.md) | Audit-chain architecture and integrity verification. |
| [Testing Documentation](docs/TESTING.md) | Automated testing and database safety. |
| [Threat Model](THREATS.md) | Security threats, mitigations, and residual risks. |
| [Development Prompts](PROMPTS.md) | Documentation of AI-assisted development and engineering decisions. |

---

## Responsible Usage

TrustVault is designed to demonstrate secure document management and practical application-security principles.

- Use designated demo accounts for evaluation.
- Upload synthetic or non-confidential demonstration files only.
- Do not expose real database credentials or session secrets.
- Do not commit `.env` files or private documents.
- Do not execute destructive database operations against hosted environments.
- Preserve historical audit evidence when investigating integrity issues.
- Do not perform unauthorized security testing against third-party systems.

Security claims should remain consistent with the actual implementation and documented threat model.

---

## License

This project is licensed under the ISC License, as specified in the project package configuration.

---

**TrustVault**

Private storage. Explicit access. A record you can examine.

Built with a focus on confidentiality, controlled authorization, accountability, and secure software engineering.

---
