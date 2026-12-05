import secrets

from django.conf import settings
from rest_framework.permissions import BasePermission


class HasWebhookSecret(BasePermission):
    message = "Webhook authentication failed."

    def has_permission(self, request, view):
        expected = settings.WEBHOOK_SHARED_SECRET
        provided = request.headers.get("X-Webhook-Secret", "")
        return bool(
            expected
            and provided
            and secrets.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
        )
