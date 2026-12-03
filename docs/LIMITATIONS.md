# Known limitations and next steps

## Limitations in the current slice

1. **Real Stripe isn't covered by automated tests.** Tests use an offline fake gateway. Before the demo, someone needs to add test keys and check card entry by hand with `4242 4242 4242 4242`.
2. **No 3-D Secure / SCA.** If a card needs extra bank verification, the charge is marked failed instead of prompting the user. Next step: confirm the PaymentIntent in the browser, and use SetupIntents when saving cards.
3. **No Stripe webhooks.** We trust the immediate response from Stripe. Disputes, refunds and delayed failures aren't tracked.
4. **Interrupted charges can get stuck.** If the server crashes mid-charge, that charge stays "processing" and retries with the same key get 409. Stripe still won't double-charge for that key. Next step: a webhook or background check that resolves stuck charges.
5. **The rate limiter is in memory.** It resets on restart and isn't shared between server processes. Next step: Redis. Lockout counts are stored in the database, so they're unaffected.
6. **No real email.** Reset links go to `backend/dev_outbox/`. Next step: an SMTP or SendGrid mailer. There is also no "verify your email address" step at registration.
7. **Registration reveals existing emails.** Registering an email that's already taken returns 409 (it's rate limited). Avoiding this needs email verification ("check your inbox").
8. **Mock registrar.** Student IDs are checked against a seeded table, not a real college system. This is in scope per the Won't Have list. Anyone who knows both a student's ID number and their date of birth could still claim the ID. Support can handle disputes, but there is no "unlink" endpoint yet (a Could Have).
9. **No database migrations.** Tables are created automatically at startup. Next step: Alembic, before the schema changes in a shared database.
10. **Minimal front end.** The UI exists only to demo the security features. The UI team owns the real one.
11. **Admin bootstrap is CLI-only.** Admins are created with `python -m app.cli create-admin`. There is a single admin role with no finer-grained permissions, and admins can't yet require a reason before acting.
12. **Booking is a stub.** `rides_stub.py` uses a hard-coded price list. The ride team must replace it, keeping `require_verified_student` and `charge_for_ride`.
13. **Small common-password list.** Next step: check against a breached-password list such as Have I Been Pwned.
14. **Free text can contain names.** Rule 24: emails and tokens are redacted automatically, but names can't be reliably detected. Support staff should not type names into the "reason" field of admin actions.
15. **Service tokens are static.** They're shared secrets in `.env` with no expiry. Rotate one by issuing a new token and updating `SERVICE_TOKENS`. Next step: short-lived signed tokens (e.g. OAuth client credentials) or mutual TLS between services.
16. **Vertical names and field lists are placeholders.** `rides`, `payments` and `ui` need confirming with the other teams.
17. **Old demo IDs.** A `dev.db` created before rule 22 still has registrar rows like `S1001`, which can no longer be linked. Delete `backend/dev.db` and re-run the seed command for a clean start.
18. **Seed accounts share one demo password.** `import-students` gives every new account the same password and refuses to run in prod. Students would normally set their own via "Forgot password".
19. **Seed import uses only 3 columns.** It reads `student_id`, `email` and `transport_eligible`, and pre-links each account. Names, billing refs, accessibility, consent and emergency-contact columns belong to other verticals and aren't stored. `STUDENT_DRIVER` rows are imported as normal student accounts; driver features belong to another team.

## Could Have items (not built; need approval)

- **Two-factor authentication (TOTP).** The team should settle whether this is Could Have (per the MoSCoW list) or core (per the features list). The login flow already has a marked hook point and a reserved column. Estimated work: about one endpoint, QR setup and recovery codes.
- New-device login notifications. The audit log already records the IP and user agent per session.
- Unusual payment activity notifications.
- Unlinking a student ID.
- Biometric login (WebAuthn / passkeys).

## Suggested next steps, in order

1. Add Stripe test keys and test card entry by hand.
2. Wire `require_verified_student` and `charge_for_ride` into the ride team's real booking endpoint.
3. Agree with Charles's team on who owns which parts of Story 4.
4. Decide on 2FA.
5. Add Alembic migrations and a real mailer before a shared deployment.
