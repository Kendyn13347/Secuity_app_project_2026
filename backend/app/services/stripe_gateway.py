"""Payment processor wrapper.

Card numbers never reach our server: the browser sends them straight to Stripe
(Stripe.js / Elements) and gives us back a PaymentMethod id like "pm_...".
We only ever handle that id plus non-sensitive card metadata.

FakeStripeGateway mimics Stripe's test-mode PaymentMethod ids
(pm_card_visa, pm_card_mastercard, pm_card_chargeDeclined, ...) so tests and
key-less local demos run offline.
"""
from dataclasses import dataclass, field
import itertools


class PaymentError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class CardInfo:
    brand: str
    last4: str
    exp_month: int
    exp_year: int


@dataclass
class PaymentResult:
    payment_intent_id: str
    status: str  # "succeeded" | "requires_action" | ...


class PaymentGateway:
    def create_customer(self, email: str, user_id: int) -> str: ...
    def attach_card(self, payment_method_id: str, customer_id: str) -> CardInfo: ...
    def update_card_expiry(self, payment_method_id: str, exp_month: int, exp_year: int) -> None: ...
    def detach_card(self, payment_method_id: str) -> None: ...
    def charge(self, *, amount_cents: int, currency: str, customer_id: str, payment_method_id: str,
               idempotency_key: str, description: str) -> PaymentResult: ...


class StripeGateway(PaymentGateway):
    def __init__(self, secret_key: str):
        import stripe
        self._stripe = stripe
        self._client = stripe.StripeClient(secret_key)

    def create_customer(self, email: str, user_id: int) -> str:
        customer = self._client.v1.customers.create(
            params={"email": email, "metadata": {"app_user_id": str(user_id)}},
            options={"idempotency_key": f"customer-{user_id}"},
        )
        return customer.id

    def attach_card(self, payment_method_id: str, customer_id: str) -> CardInfo:
        try:
            pm = self._client.v1.payment_methods.retrieve(payment_method_id)
            if pm.type != "card":
                raise PaymentError("unsupported_payment_method", "Only cards are supported.")
            if pm.customer and pm.customer != customer_id:
                raise PaymentError("invalid_payment_method", "That payment method can't be used.")
            if not pm.customer:
                pm = self._client.v1.payment_methods.attach(payment_method_id, params={"customer": customer_id})
        except self._stripe.CardError as e:
            raise PaymentError("card_declined", e.user_message or "The card was declined.")
        except self._stripe.InvalidRequestError:
            raise PaymentError("invalid_payment_method", "That payment method is not valid.")
        card = pm.card
        return CardInfo(brand=card.brand, last4=card.last4, exp_month=card.exp_month, exp_year=card.exp_year)

    def update_card_expiry(self, payment_method_id: str, exp_month: int, exp_year: int) -> None:
        try:
            self._client.v1.payment_methods.update(
                payment_method_id, params={"card": {"exp_month": exp_month, "exp_year": exp_year}})
        except self._stripe.StripeError:
            raise PaymentError("update_failed", "The card could not be updated.")

    def detach_card(self, payment_method_id: str) -> None:
        try:
            self._client.v1.payment_methods.detach(payment_method_id)
        except self._stripe.InvalidRequestError:
            pass  # already detached

    def charge(self, *, amount_cents, currency, customer_id, payment_method_id, idempotency_key, description):
        try:
            pi = self._client.v1.payment_intents.create(
                params={
                    "amount": amount_cents,
                    "currency": currency,
                    "customer": customer_id,
                    "payment_method": payment_method_id,
                    "confirm": True,
                    "description": description,
                    "automatic_payment_methods": {"enabled": True, "allow_redirects": "never"},
                },
                # Stripe's own idempotency: a retried request with the same key
                # returns the original PaymentIntent instead of charging again.
                options={"idempotency_key": idempotency_key},
            )
        except self._stripe.CardError as e:
            raise PaymentError(e.code or "card_declined", e.user_message or "The card was declined.")
        except self._stripe.StripeError:
            raise PaymentError("processor_error", "The payment could not be processed. Try again.")
        return PaymentResult(payment_intent_id=pi.id, status=pi.status)


_FAKE_CARDS = {
    "pm_card_visa": CardInfo("visa", "4242", 12, 2034),
    "pm_card_mastercard": CardInfo("mastercard", "4444", 12, 2034),
    "pm_card_amex": CardInfo("amex", "8431", 12, 2034),
    "pm_card_chargeDeclined": CardInfo("visa", "0002", 12, 2034),
}


@dataclass
class FakeStripeGateway(PaymentGateway):
    """In-memory stand-in for Stripe. Records calls so tests can assert on them.

    Any id of the form <test-card-name>[_suffix] works, e.g. "pm_card_visa_abc",
    so many unique payment methods can be created in tests.
    """
    customers: dict = field(default_factory=dict)
    attached: dict = field(default_factory=dict)  # pm id -> customer id
    charges: list = field(default_factory=list)
    _intents_by_key: dict = field(default_factory=dict)
    _ids: itertools.count = field(default_factory=lambda: itertools.count(1))

    def _card_for(self, pm_id: str) -> CardInfo | None:
        for prefix, info in _FAKE_CARDS.items():
            if pm_id == prefix or pm_id.startswith(prefix + "_"):
                return CardInfo(**vars(info))
        return None

    def create_customer(self, email, user_id):
        cid = f"cus_fake_{user_id}"
        self.customers[cid] = email
        return cid

    def attach_card(self, payment_method_id, customer_id):
        card = self._card_for(payment_method_id)
        if card is None:
            raise PaymentError("invalid_payment_method", "That payment method is not valid.")
        owner = self.attached.get(payment_method_id)
        if owner and owner != customer_id:
            raise PaymentError("invalid_payment_method", "That payment method can't be used.")
        self.attached[payment_method_id] = customer_id
        return card

    def update_card_expiry(self, payment_method_id, exp_month, exp_year):
        if payment_method_id not in self.attached:
            raise PaymentError("update_failed", "The card could not be updated.")

    def detach_card(self, payment_method_id):
        self.attached.pop(payment_method_id, None)

    def charge(self, *, amount_cents, currency, customer_id, payment_method_id, idempotency_key, description):
        if idempotency_key in self._intents_by_key:  # same behaviour as Stripe
            return self._intents_by_key[idempotency_key]
        if self.attached.get(payment_method_id) != customer_id:
            raise PaymentError("invalid_payment_method", "That payment method can't be used.")
        if "chargeDeclined" in payment_method_id:
            raise PaymentError("card_declined", "Your card was declined.")
        result = PaymentResult(payment_intent_id=f"pi_fake_{next(self._ids)}", status="succeeded")
        self.charges.append({"amount": amount_cents, "customer": customer_id, "pm": payment_method_id,
                             "key": idempotency_key})
        self._intents_by_key[idempotency_key] = result
        return result
