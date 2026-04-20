from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class BillingService:
    stripe_secret_key: str = ""

    @classmethod
    def from_env(cls) -> "BillingService":
        return cls(stripe_secret_key=os.getenv("STRIPE_SECRET_KEY", ""))

    @property
    def stripe_configured(self) -> bool:
        return bool(self.stripe_secret_key.strip())

    def status(self) -> dict:
        return {
            "stripe_configured": self.stripe_configured,
            "checkout_enabled": False,
            "message": "Stripe checkout is not implemented yet.",
        }
