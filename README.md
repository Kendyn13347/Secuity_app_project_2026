# Student Transportation Portal: Team 2 (Security / Payments)

Login security, student ID verification, payment security and breach-response tools.

- **Backend:** FastAPI + SQLAlchemy (`backend/`)
- **Front end:** minimal static pages (`frontend/`), served by the backend

## Run it locally

Requires Python 3.11+.

```bash
cd backend
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp ../.env.example .env                     # edit if you have Stripe test keys
.venv/bin/python -m app.cli import-students # 30 class seed students (asks for a shared demo password)
.venv/bin/python -m app.cli seed-registrar  # practice IDs for the self-link flow, e.g. STU-900001 / 2004-05-17
.venv/bin/python -m app.cli create-admin support@school.edu
.venv/bin/uvicorn app.main:create_app --factory --reload
```

Open http://localhost:8000. API docs (dev only) are at http://localhost:8000/api/docs.

- **No Stripe keys:** with `STRIPE_SECRET_KEY` empty, the app uses an offline **fake** gateway, and the UI offers test cards from a dropdown.
- **Stripe test mode:** add your keys from the [Stripe test dashboard](https://dashboard.stripe.com/test/apikeys), then enter card `4242 4242 4242 4242` with any future date and any CVC.
- **Password-reset emails:** in dev, these are written to `backend/dev_outbox/`. That folder is git-ignored.
- **Safari:** if Safari won't keep you signed in on `http://localhost`, set `COOKIE_SECURE=false` in `.env`. This is dev only and is blocked in prod.

## Run the tests

```bash
cd backend && .venv/bin/pytest
```

## For other teams: how to plug in

| You need | Use |
|---|---|
| Only verified students can book | Add `user: User = Depends(require_verified_student)` (from `app.deps`) to your endpoint. It returns 403 `student_id_not_verified` otherwise. |
| Any signed-in user | `Depends(get_current_user)`. It returns 401 if not signed in and checks CSRF on POST/PUT/DELETE. |
| Charge for a ride | `app.services.charges.charge_for_ride(...)`. The **price must come from your server-side ride data**, never from the request. The client must send an `Idempotency-Key` header. See `app/routers/rides_stub.py`. |
| Call the API from the browser | Send `credentials: "same-origin"`, `Content-Type: application/json`, and an `X-CSRF-Token` header holding the `csrf_token` from `/api/auth/login` or `/api/auth/me`. |

**Server-to-server lookups (rule 20).** Each vertical gets its own service token. Generate one with `python -m app.cli new-service-token`, then add it to `SERVICE_TOKENS` in `.env`, e.g. `{"rides": "..."}`. Call it like this:

```
POST /api/internal/students/lookup
Authorization: Bearer <your vertical's token>
{"student_id": "STU-123456", "fields": ["eligible"]}
```

Each token can only read its own vertical's fields. The lists are in `app/security/service_auth.py`.

`app/routers/rides_stub.py` is a **placeholder** for the ride team's real booking endpoint.

**Error format** (all endpoints): `{"error": {"code": "...", "message": "...", "correlation_id": "..."}}`. Send an `X-Correlation-ID` header and we reuse it, so one action can be traced across every team's logs. Status codes:

- 401: not signed in
- 402: payment declined
- 403: not allowed
- 404: not found
- 409: conflict
- 415: body is not JSON
- 422: invalid input
- 429: rate limited

## Docs

- [docs/STATUS_REPORT.md](docs/STATUS_REPORT.md): how each user story is met
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): known limitations and next steps
- [docs/TLS_DEPLOYMENT.md](docs/TLS_DEPLOYMENT.md): HTTPS and certificate setup for deployment
