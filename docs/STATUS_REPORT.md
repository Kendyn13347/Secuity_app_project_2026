# Team 2 Status Report: Security & Payments Vertical Slice

**Status:** all Must Haves and security rules 20-25 implemented, with 121 automated tests passing (`cd backend && .venv/bin/pytest`).

## Story 1: Secure login verification

*As a student, I want my account to require secure login verification so that only I can access my account and personal information.*

| Requirement | How it is met |
|---|---|
| Hashed passwords | Passwords are hashed with **argon2id** (`app/security/passwords.py`). Plaintext is never stored or logged, and validation errors never echo submitted values. |
| Sessions with expiry and secure cookies | Server-side sessions. The cookie holds a random 256-bit token; the database stores only its SHA-256 hash. Sessions expire exactly 1 hour after sign-in (rule 21). Cookie flags are `HttpOnly`, `Secure`, `SameSite=Lax`, with the `__Host-` prefix. |
| Logout really ends the session | Logout revokes the session row in the database, so a copied cookie stops working. There is also a "Sign out everywhere" option. |
| Rate limiting and lockout | 5 wrong passwords lock the account for 15 minutes. Logins are also limited to 20 attempts per IP per 5 minutes, which returns 429 with a `Retry-After` header. |
| Generic errors | Unknown email, wrong password and locked account all return the same "Invalid email or password." Login timing is equalised so response time doesn't reveal whether an account exists. |
| Password rules | At least 12 characters, at most 128, not a common password, and must not contain the email name. These follow NIST SP 800-63B. |
| Password reset | The reset token is random, stored hashed, single-use, expires after 30 minutes, and is invalidated when a newer one is requested. The link puts the token in the URL fragment, so it never reaches server logs. A successful reset signs out every session. Requesting a reset gives the same reply whether or not the email exists. |
| CSRF protection | A per-session CSRF token is required in a header on every state-changing request. Request bodies must be JSON. |
| Security headers | Content-Security-Policy, X-Frame-Options, nosniff, Referrer-Policy, and HSTS in prod. |
| 2FA readiness | Login is written as a two-step flow with a marked hook point and a reserved `totp_secret_encrypted` column. TOTP can be added without a rewrite. |

## Story 2: Link a student ID

*As a student, I want to link my student ID to the transportation service so that I can use my ID to access eligible transportation services.*

| Requirement | How it is met |
|---|---|
| Verification method (MVP) | The student enters their student ID and date of birth. Both must match an active record in a mock **registrar** table (seeded with `app.cli seed-registrar`). Checking the date of birth stops someone from claiming another student's ID just by knowing the number. A wrong ID and a wrong DOB get the same error. Attempts are limited to 5 per 15 minutes. |
| One ID per account | The database has unique constraints on both `student_id` and `user_id`. A second account trying the same ID gets 409 `student_id_in_use`. |
| Booking requires a verified ID | The reusable `require_verified_student` guard returns 403 `student_id_not_verified` with a clear message. It is used by the booking endpoint. |
| Minimum data stored | We store the ID number, status and verification time. The date of birth is checked and then discarded. No photos. The ID is masked in API responses. |

## Story 3: Payment info securely stored and verified

*As a student, I want my payment information securely stored and verified so that I can pay for transportation without worrying about unauthorized charges.*

| Requirement | How it is met |
|---|---|
| No raw card data | The browser sends card details straight to **Stripe** (Stripe.js Elements) and gets back a `pm_...` token. Our database holds only the Stripe IDs, card brand, last 4 digits and expiry. The API rejects anything that isn't a `pm_` token, such as a raw card number. |
| Payment verified before the ride is confirmed | The booking endpoint charges the card first; the ride is confirmed only if the charge succeeds. A declined card returns 402 and no booking is made. Expired or disabled cards are rejected before Stripe is called. |
| Server-side pricing | The ride price comes from the server, never from the client, so a user can't change what they pay. |
| Idempotent charge | The client sends an `Idempotency-Key` header. A unique `(user, key)` row is claimed before calling Stripe, and the same key is passed to Stripe. A double click returns the original result without charging again. Reusing a key for a different ride is rejected. |
| Ownership | Every payment query is filtered by the signed-in user. Another user's card returns 404, and that applies to listing, updating, deleting and paying with it. |
| HTTPS/TLS | Documented in `docs/TLS_DEPLOYMENT.md`. Prod refuses to start without HTTPS settings and sends HSTS. |

## Story 4 (shared with Charles's team): Payment info kept up to date and secure

| Criterion | How it is met |
|---|---|
| **A.** Securely link payment info | Students can add, list, update (expiry, default card) and remove cards. Removing a card also detaches it at Stripe. |
| **B.** Customer-service tools for breaches | An admin/support role, checked **on the server** (students get 403, and the attempt is audited), can: look up a user; lock or unlock the account (locking also signs them out); force a password reset (signs them out and emails a reset link); sign the user out of all sessions; disable all of a user's stored cards; or remove a card. |
| Audit log | Records registration, logins, failed logins, lockouts, logout, password reset requests and changes, student ID linking, payment method changes, charges, admin actions and denied admin attempts. It stores who did it, to whom, the IP and the time. Details are scrubbed so passwords, tokens and card data can never be logged. Admins view it via `/api/admin/audit`. |

## Security & system rules 20-25

| Rule | How it is met |
|---|---|
| **20.** Service token per vertical, each unlocking only that vertical's fields | Other verticals call `POST /api/internal/students/lookup` with `Authorization: Bearer <token>`. Tokens are set per vertical in `SERVICE_TOKENS`, must be at least 32 characters, and must all be different. A field list per vertical lives in `app/security/service_auth.py`. Asking for another vertical's field returns 403 and is audited. A user's login cookie does not work on this API. |
| **21.** Student logins expire after 1 hour | Sessions get a fixed 60-minute lifetime from sign-in, and activity doesn't extend it. The setting can't be raised above 60. The cookie also has `Max-Age=3600`. |
| **22.** `student_id` must be `STU-######` | Checked with `^STU-\d{6}$` on linking and on service lookups. Anything else (lowercase, missing digits, extra spaces) gets 422 `invalid_student_id_format`. |
| **23.** Every error returns a `correlation_id` | Every request gets an ID, sent back as the `X-Correlation-ID` header and included in every error body, including 401, 404, 415, 422, 429 and 500. A valid incoming `X-Correlation-ID` from another team is reused, and each error is logged with its ID. |
| **24.** Logs never contain tokens, emails or names | A redaction filter on all loggers (including uvicorn's access log) replaces emails, bearer tokens, Stripe IDs and keys, and long opaque tokens. The audit log drops any `email`/`name`/`token` field and redacts emails or tokens found in its values. We never log request bodies or cookies. |
| **25.** Student ID lookups are rate-limited | Linking is limited per account (5 per 15 minutes) and per IP (20 per 15 minutes), so creating more accounts doesn't help a guesser. Service lookups are limited per vertical (60 per minute). Hitting a limit is audited. |

## General rules

- **Secrets:** read only from environment variables. `.env.example` has placeholders, and `.env` is git-ignored.
- **Input and SQL:** all input is validated on the server with Pydantic, and all SQL goes through the SQLAlchemy ORM (no string-built SQL).
- **Errors:** one consistent JSON error format with correct status codes.

## Test coverage

| Test file | What it covers |
|---|---|
| `test_foundation.py` | Hashing, password rules, headers, error format |
| `test_auth.py` | Login success and failure, generic errors, secure cookies, CSRF, logout, expired and invalid sessions, lockout, IP rate limit, password reset (success, single-use, expired, invalid, no enumeration) |
| `test_student_id.py` | Link success, invalid ID, wrong DOB, duplicate ID, one ID per account, rate limit |
| `test_payments.py` | Add, update and remove with test tokens; raw card numbers rejected; cross-user access blocked; booking blocked without a verified ID; idempotent charge; declined and expired cards |
| `test_security_rules.py` | Rules 20-25: per-vertical field access, token checks, correlation IDs on every error type, log and audit redaction during a full flow |
| `test_admin.py` | Every admin endpoint returns 403 for students and 401 when signed out; lock, unlock, force reset, revoke sessions, disable and remove cards; audit contents |
