"""Outgoing email.

The MVP has no real email provider. In dev, messages are written to the
git-ignored ./dev_outbox folder so you can click reset links locally. Tests use
MemoryMailer. A real deployment would add an SMTP / SendGrid implementation.
Messages are never written to the application log (they contain tokens).
"""
import json
import time
from dataclasses import dataclass, field
from pathlib import Path


class Mailer:
    def send(self, to: str, subject: str, body: str) -> None:
        raise NotImplementedError


@dataclass
class MemoryMailer(Mailer):
    sent: list = field(default_factory=list)

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append({"to": to, "subject": subject, "body": body})


class DevOutboxMailer(Mailer):
    def __init__(self, folder: str = "dev_outbox") -> None:
        self.folder = Path(folder)

    def send(self, to: str, subject: str, body: str) -> None:
        self.folder.mkdir(exist_ok=True)
        path = self.folder / f"{time.time_ns()}.json"
        path.write_text(json.dumps({"to": to, "subject": subject, "body": body}, indent=2))
