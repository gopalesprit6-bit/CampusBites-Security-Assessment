# Security Assessment & Vulnerability Report: CampusBites

An end-to-end black-box penetration testing and security assessment of **CampusBites**, a Next.js (App Router) + Supabase web application.

> **Disclaimer:** This assessment was conducted with the application owner's knowledge, exclusively for educational and authorized testing purposes. All testing adhered to ethical hacking standards — no malicious actions or destructive data modifications were executed. Sensitive values such as credentials are withheld from this report.
>
> **Status:** All findings were reported to the owner and have since been **remediated**. This report is published as a learning record after the fixes were applied.

---

## Executive Summary

During a black-box security audit, multiple vulnerabilities were identified across the application stack — ranging from **PostgREST Row-Level Security (RLS) misconfigurations** to **sensitive data exposure in public Git history**.

The most critical finding allowed an unauthenticated attacker to recover hardcoded fallback admin credentials from historical Git commits and authenticate through a Next.js Server Action, resulting in a **full administrative account takeover**.

---

## Summary of Findings

| ID | Title | Severity | Status |
|---|---|---|---|
| **CB-01** | Hardcoded Fallback Credentials via Git History Mining | **CRITICAL (9.8)** | Fixed |
| **CB-02** | Supabase Row-Level Security (RLS) Misconfiguration (PII Leak) | **HIGH (7.5)** | Fixed |
| **CB-03** | Anonymity Flag Bypass via Foreign-Key Relation Joining | **MEDIUM (5.3)** | Fixed |

---

## Detailed Findings & Proof of Concepts (PoC)

### CB-01: Full Admin Panel Takeover via Hardcoded Fallback Credentials

* **Vulnerability Class:** Hardcoded Credentials / Improper Authentication (CWE-798 / CWE-287)
* **CVSS v3.1 Score:** **9.8** (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)

#### 1. Analysis

Analysis of the client-side JavaScript bundles revealed that the `/admin-login` route uses a Next.js Server Action for authentication. Mining the application's public Git history (`git log --all`) then uncovered historical fallback authentication logic in the server action code, of this form:

```typescript
const expectedId = process.env.ADMIN_PANEL_ID || "<FALLBACK_ID>";
const expectedPassword = process.env.ADMIN_PANEL_PASSWORD || "<FALLBACK_PASSWORD>";
```

Because the production environment variables were not set, the hardcoded fallback values were the live credentials.

#### 2. Proof of Concept (PoC)

Invoking the Server Action directly with the recovered fallback credentials (values withheld) returned **HTTP 200 OK** and issued an authenticated admin session cookie, confirming the takeover.

#### 3. Result

Full access to the administrative sub-routes (`/admin/users`, `/admin/dishes`, `/admin/reports`, `/admin/settings`) was obtained without any prior authentication.

---

### CB-02: Unauthenticated PII Data Leakage via Supabase RLS

* **Vulnerability Class:** Improper Access Control / Missing Row-Level Security (CWE-284)
* **CVSS v3.1 Score:** **7.5** (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)

#### 1. Analysis

Extraction of the client bundle revealed the public Supabase REST endpoint and the `anon` key. Because `SELECT` Row-Level Security policies were missing on the backend database, unauthenticated users could query restricted tables directly through the PostgREST API.

#### 2. Proof of Concept (PoC)

```bash
curl -s "https://<PROJECT_REF>.supabase.co/rest/v1/users?select=*" \
  -H "apikey: <ANON_KEY>" \
  -H "Authorization: Bearer <ANON_KEY>"
```

#### 3. Result

The request returned full user profiles, including names, Google OAuth email addresses, internal roles, and avatar URLs — with no login session at all.

---

### CB-03: Review Anonymity Bypass via Relation Joining

* **Vulnerability Class:** Information Exposure / Privacy Violation (CWE-200)
* **CVSS v3.1 Score:** **5.3** (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)

#### 1. Analysis

The UI allows students to post reviews with `is_anonymous: true`. However, PostgREST foreign-key joins let unauthenticated clients append the `users` table relation to any anonymous review, defeating the anonymity flag.

#### 2. Proof of Concept (PoC)

```bash
curl -s "https://<PROJECT_REF>.supabase.co/rest/v1/reviews?select=id,review_text,is_anonymous,users(id,full_name,email)&is_anonymous=eq.true" \
  -H "apikey: <ANON_KEY>" \
  -H "Authorization: Bearer <ANON_KEY>"
```

#### 3. Result

The reviewer's real identity and email address were revealed alongside their "anonymous" feedback.

---

## Verification Note on Write Operations

Initial responses suggested that RLS might also permit `PATCH` (update) operations, because PostgREST returned `HTTP 204 No Content`. Further testing confirmed this was a false positive — a silent 0-row modification no-op when `Prefer: return=minimal` is used.

**Write-access verification confirmed that RLS correctly blocked unauthorized `INSERT`, `UPDATE`, and `DELETE` requests.**

---

## Remediation Applied

1. **Production Environment Variables:** Strong, explicit values for the admin credentials were set in the hosting environment, overriding the fallbacks.
2. **Fail-Closed Logic:** Default credential strings were removed from the codebase, so a missing environment variable can no longer become a working login.
3. **Database RLS Hardening:** Strict `SELECT` Row-Level Security policies were enabled on the `users` and `reviews` tables in Supabase.
4. **Git History Scrubbing:** Historical commits containing sensitive default values were purged from the repository history.

---

## Methodology

1. **Reconnaissance** — mapped the attack surface: JS bundles, API routes, server actions, and exposed configuration.
2. **Enumeration** — directory and endpoint discovery with standard tooling (ffuf, gobuster, feroxbuster, Burp Suite, nuclei).
3. **Analysis** — extracted endpoints and service URLs from the client bundles; reviewed public Git history for leaked logic and secrets.
4. **Exploitation (controlled)** — verified each finding with minimal, non-destructive proof-of-concept requests.
5. **Reporting** — documented findings with severity ratings and remediation steps, and shared them with the owner for fixing.
